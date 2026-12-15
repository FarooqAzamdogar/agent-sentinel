"""Codex CLI's side of `hook install`, `hook uninstall` and `doctor`: its files, and what they say about the hooks.

Written from Codex's hooks guide, its configuration pages and its source at
the release tag rust-v0.173.0, as they were read on 2026-12-03. It has NOT
been run against Codex, and nothing here starts `codex`.

The files (FOLDER, codex_home, system_folder)
---------------------------------------------
    $CODEX_HOME/hooks.json      one user's hooks; CODEX_HOME is ~/.codex unless the variable moves it
    <project>/.codex/hooks.json a project's hooks, read in a project Codex trusts
    /etc/codex/hooks.json       the system's (Windows: %ProgramData%\\OpenAI\\Codex\\hooks.json): managed,
                                so they need no approval and no user can switch them off
    $CODEX_HOME/config.toml     where Codex keeps which hooks the user approved ([hooks.state]) and
                                the switch that turns hooks off ([features] hooks = false)
    <system folder>/requirements.toml   an administrator's switches

What `hook install codex` writes (hook_groups, hook_entry)
----------------------------------------------------------
Matcher groups for SessionStart, PreToolUse (every tool: no matcher) and
PostToolUse (MCP tools; every tool with --scan-all-results), each with one
handler of type "command". Codex takes a command as ONE line for a shell, not
as a list of words, so the line is quoted for the shell that will read it
(shell_line): on Windows `%COMSPEC% /C`, written as "commandWindows" as well
as "command"; elsewhere `$SHELL -lc`. PreToolUse and PostToolUse carry
"onFailure": "block" (BLOCKING_EVENTS): Codex 0.173.0 and later then block
when the hook cannot start, crashes or times out. The field is in Codex's
source and not in its documentation. `doctor` judges an entry by the same
definition (entry_problems).

What `doctor` reads (doctor_lines)
----------------------------------
The three hooks.json files for agent-sentinel's entries; the user's
config.toml for each entry's state and the [features] switch; the system's
requirements.toml for the administrator's switches. It reports what presence
and absence prove and no more: Codex approves a hook by a hash of its
definition, which is not computed here, so an approval on record is not
called valid, and an entry with none is called not trusted. A file that
cannot be read with certainty is "cannot tell", which counts against the
installation. Python 3.10 has no TOML reader, so the two TOML files are read
by a small strict one (read_toml), on every Python alike.

Bounds: MAX_TOML_BYTES and MAX_TOML_DEPTH for a TOML file, config_file's for
hooks.json, control_plane.MAX_HOOK_ENTRIES entries of one file.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import codex_hooks, hosts
from .cli_common import EXIT_ERROR, EXIT_OK, CommandError, full_path, load_policy, shown_path
from .textutil import printable

HOST = codex_hooks.HOST
Finding = tuple[str, str]  # ("ok" | "info" | "warn" | "fail", what doctor says)

# Where Codex keeps one user's files, the variable that moves it, and the files this module knows in it.
FOLDER = ".codex"
HOME_VARIABLE = "CODEX_HOME"
HOOKS_FILE = "hooks.json"
CONFIG_FILE = "config.toml"
REQUIREMENTS_FILE = "requirements.toml"
MAX_CODEX_HOME_CHARS = 4096
# The system's folder, whose hooks.json is managed. On Windows it is under %ProgramData%.
SYSTEM_FOLDER = "/etc/codex"
WINDOWS_SYSTEM_FOLDER = ("OpenAI", "Codex")
WINDOWS_PROGRAM_DATA = "ProgramData"

# What `hook install codex` writes.
HOOK_TIMEOUT_SECONDS = 60  # Codex's own default is 600
ON_FAILURE = "onFailure"
BLOCK = "block"
WINDOWS_COMMAND = "commandWindows"
# The events whose entries carry "onFailure": "block". Not SessionStart: nothing records what a block does
# there, and a session whose start the hook did not see has every flow mark set.
BLOCKING_EVENTS = (codex_hooks.PRE_TOOL_USE, codex_hooks.POST_TOOL_USE)
INSTALLED_EVENTS = (codex_hooks.SESSION_START, codex_hooks.PRE_TOOL_USE, codex_hooks.POST_TOOL_USE)
# PostToolUse by default: what MCP servers return. A regular expression, as Codex reads a matcher.
RESULTS_MATCHER = "^mcp__.*$"
# A matcher that leaves no tool out: none at all, or one of these.
EVERY_TOOL = ("", "*")
# The longest command line of a hook entry that is split into words to see whose it is.
MAX_COMMAND_CHARS = 16 * 1024
# The words `hook install codex` may write after "hook codex": the options that take a value, and the switches.
WRITTEN_OPTIONS = ("--policy", "--audit", "--state-dir", "--audit-key-file", "--audit-max-bytes")
WRITTEN_SWITCHES = ("--no-log-args", "--audit-required", "--monitor")
# How many fields or words that the installer does not write doctor names for one entry.
MAX_SHOWN_DIFFERENCES = 5
AGAIN = "Install the hooks again: agent-sentinel hook install codex"

# The Codex versions that brought what the hooks rest on (read from its source at the release tags).
HOOKS_SINCE = (0, 124, 0)  # hooks on by default
TRUST_SINCE = (0, 129, 0)  # a hook must be approved before it runs
ON_FAILURE_SINCE = (0, 173, 0)  # "onFailure": "block"
WRITTEN_AGAINST = (0, 173, 0)

# The TOML reader's bounds.
MAX_TOML_BYTES = 1024 * 1024
MAX_TOML_DEPTH = 16


# ---- where the files are ---------------------------------------------------------------------------

def codex_home(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    """The folder Codex keeps one user's files in: CODEX_HOME when it is set, .codex in the user's folder otherwise.

    None when CODEX_HOME is set to something that is no full path (which
    folder Codex then uses is not for doctor to guess), or when the
    environment names no user folder.
    """
    from . import home

    environ = os.environ if environ is None else environ
    moved = environ.get(HOME_VARIABLE, "")
    if moved:
        if len(moved) > MAX_CODEX_HOME_CHARS or "\x00" in moved or not home.is_absolute(moved, platform):
            return None
        return Path(moved)
    user = home.user_folder(environ, platform)
    return None if user is None else user / FOLDER


def system_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> str | None:
    """The folder Codex reads the system's hooks.json and requirements.toml from; None when it cannot be told."""
    environ = os.environ if environ is None else environ
    if (platform or sys.platform) != "win32":
        return SYSTEM_FOLDER
    data = environ.get(WINDOWS_PROGRAM_DATA, "")
    if not data or "\x00" in data or len(data) > MAX_CODEX_HOME_CHARS:
        return None
    return "\\".join((data.rstrip("\\/"), *WINDOWS_SYSTEM_FOLDER))


def is_system_location(path: str) -> bool:
    """Whether a path, by its text, is in a folder Codex reads managed hooks from, on any system."""
    text = path.replace("\\", "/").lower().rstrip("/")
    return bool(re.search(r"(^|/)etc/codex(/|$)", text) or re.search(r"/programdata/openai/codex(/|$)", text))


def codex_present(environ: Mapping[str, str] | None = None, cwd: str | Path | None = None,
                  platform: str | None = None) -> bool:
    """Whether Codex has been used by this account or in this folder: a .codex folder in either.

    Without one doctor says nothing about Codex and leaves the system's files alone.
    """
    folders = [Path(cwd if cwd is not None else os.getcwd()) / FOLDER]
    user = codex_home(environ, platform)
    if user is not None:
        folders.append(user)
    return any(folder.is_dir() for folder in folders)


def hook_files() -> list[str]:
    """The hooks.json files of this account and this folder, for the texts that name them."""
    user = codex_home()
    return [str(user / HOOKS_FILE) if user is not None else f"~/{FOLDER}/{HOOKS_FILE}", f"{FOLDER}/{HOOKS_FILE}"]


# ---- the hook entry --------------------------------------------------------------------------------

def shell_line(words: list[str], platform: str | None = None) -> str:
    """A command's words as the one line Codex hands a shell, quoted so that each word arrives whole.

    On Windows the line is run as `%COMSPEC% /C "<line>"`: a word with a
    blank or a character cmd reads as its own goes in double quotes. cmd
    expands %NAME% inside quotes too and has no way to write a double quote
    inside them, so a word with "%", a double quote or a line break is
    refused (CommandError): install agent-sentinel, or keep the policy, in a
    folder without them. Elsewhere the line is run as `$SHELL -lc <line>`,
    and each word is quoted as a POSIX shell reads it.
    """
    if (platform or sys.platform) != "win32":
        return " ".join(shlex.quote(word) for word in words)
    quoted = []
    for word in words:
        if any(ch in word for ch in '"%\r\n\x00'):
            raise CommandError(f"the path {printable(word, limit=200)} holds a character that cannot be written into "
                               "a command line for Windows (a double quote, a percent sign or a line break); use a "
                               "folder without it")
        if word and not re.search(r"[\s&|<>^()!,;=]", word):
            quoted.append(word)
        else:
            # A backslash before the closing quote would be read as escaping it: doubled, it is itself.
            ending = len(word) - len(word.rstrip("\\"))
            quoted.append('"' + word + "\\" * ending + '"')
    return " ".join(quoted)


def hook_entry(event: str, words: list[str], platform: str | None = None) -> dict[str, Any]:
    """The hook entry for one event: the command line that runs `agent-sentinel hook codex`, and how it fails."""
    line = shell_line(words, platform)
    entry: dict[str, Any] = {"type": "command", "command": line}
    if (platform or sys.platform) == "win32":
        entry[WINDOWS_COMMAND] = line
    entry["timeout"] = HOOK_TIMEOUT_SECONDS
    if event in BLOCKING_EVENTS:
        entry[ON_FAILURE] = BLOCK
    return entry


def hook_groups(words: list[str], scan_all_results: bool = False,
                platform: str | None = None) -> dict[str, list[dict[str, Any]]]:
    """The "hooks" of a Codex hooks.json with only agent-sentinel's entries: event -> matcher groups.

    SessionStart and PreToolUse have no matcher, which is how Codex's guide
    says to cover everything. PostToolUse runs for MCP tools; for every tool
    with scan_all_results. PermissionRequest is left out (codex_hooks.py says why).
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for event in INSTALLED_EVENTS:
        group: dict[str, Any] = {}
        if event == codex_hooks.POST_TOOL_USE and not scan_all_results:
            group["matcher"] = RESULTS_MATCHER
        group["hooks"] = [hook_entry(event, words, platform)]
        groups[event] = [group]
    return groups


def is_ours(handler: Any) -> bool:
    """Whether a hook entry of a Codex hooks.json runs `agent-sentinel hook codex`, in either of its command lines."""
    if not isinstance(handler, dict):
        return False
    from .launch import shell_words

    for key in ("command", WINDOWS_COMMAND):
        line = handler.get(key)
        if isinstance(line, str) and hosts.runs_our_hook(shell_words(line[:MAX_COMMAND_CHARS]), HOST):
            return True
    return False


def line_words(line: str, platform: str | None = None) -> list[str] | None:
    """The words of a hook entry's command line, when the WHOLE line is what shell_line writes for those words
    on this system; None for any other line.

    A line that starts the hook and then goes on (`... >NUL 2>&1 & exit 0`) is not such a line: what follows
    the hook decides what Codex is answered.
    """
    if len(line) > MAX_COMMAND_CHARS:
        return None
    from .launch import shell_words

    words = shell_words(line)
    # shell_line doubles the backslashes a quoted word ends with; shell_words leaves them doubled.
    halved = [word[:len(word.rstrip("\\"))] + "\\" * ((len(word) - len(word.rstrip("\\"))) // 2) for word in words]
    for candidate in (words, halved):
        try:
            if candidate and shell_line(candidate, platform) == line:
                return candidate
        except CommandError:
            continue
    return None


def entry_problems(event: str, group: dict[str, Any], handler: dict[str, Any],
                   platform: str | None = None) -> list[Finding]:
    """What is wrong with one of agent-sentinel's entries, held against what `hook install codex` writes on this
    system (hook_entry, hook_groups): each command line as a whole, the matcher, the type, the timeout and the
    failure switch. "fail": the hook does not run, or not for the calls it was installed for, or its answer is
    lost. "warn": every other difference."""
    problems: list[Finding] = []
    if event not in codex_hooks.EVENTS:
        problems.append(("warn", f"it is written under {printable(event, limit=40)}, an event this hook does not "
                                 "answer: every such event is refused with exit code 2"))
        return problems
    if handler.get("type", "command") != "command":
        problems.append(("fail", "its \"type\" is not \"command\", so Codex does not run it as a command"))
    if handler.get("async") is True:
        problems.append(("fail", "it has \"async\": true, and Codex lets an async hook block nothing"))
    windows = (platform or sys.platform) == "win32"
    runs = WINDOWS_COMMAND if windows and WINDOWS_COMMAND in handler else "command"
    other = "command" if runs == WINDOWS_COMMAND else WINDOWS_COMMAND
    problems += _line_problems(runs, handler.get(runs), True, platform)
    if other in handler:
        problems += _line_problems(other, handler[other], False, platform)
    if windows and WINDOWS_COMMAND not in handler:
        problems.append(("warn", f"it has no \"{WINDOWS_COMMAND}\" where `hook install codex` writes one on "
                                 "Windows"))
    if event in BLOCKING_EVENTS and handler.get(ON_FAILURE) != BLOCK:
        problems.append(("warn", f"it has no \"{ON_FAILURE}\": \"{BLOCK}\", so on every Codex version a hook that "
                                 "cannot start, crashes or times out lets the call run"))
    timeout = handler.get("timeout")
    if timeout is None:
        problems.append(("warn", f"it has no \"timeout\" where `hook install codex` writes {HOOK_TIMEOUT_SECONDS}, "
                                 "so Codex waits its own time for the hook"))
    elif isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        problems.append(("warn", "its \"timeout\" is no number, so doctor cannot tell how long Codex waits for the "
                                 "hook"))
    elif timeout <= 0:
        problems.append(("fail", f"its \"timeout\" is {timeout:g}, which leaves the hook no time to answer"))
    elif timeout != HOOK_TIMEOUT_SECONDS:
        problems.append(("warn", f"its \"timeout\" is {timeout:g} where `hook install codex` writes "
                                 f"{HOOK_TIMEOUT_SECONDS}, so Codex may not wait as long as a check takes"))
    matcher = group.get("matcher")
    written = (*EVERY_TOOL, RESULTS_MATCHER) if event == codex_hooks.POST_TOOL_USE else EVERY_TOOL
    if matcher is not None and matcher not in written:
        shown = printable(matcher, limit=80) if isinstance(matcher, str) else "a value that is no text"
        if event == codex_hooks.PRE_TOOL_USE:
            problems.append(("fail", f"its matcher is {shown}: calls of the tools it leaves out are not checked. "
                                     "`hook install codex` writes PreToolUse without a matcher"))
        elif event == codex_hooks.POST_TOOL_USE:
            problems.append(("fail", f"its matcher is {shown}: what the tools it leaves out return is not scanned. "
                                     f"`hook install codex` writes {RESULTS_MATCHER}, or no matcher with "
                                     "--scan-all-results"))
        else:
            problems.append(("warn", f"its matcher is {shown} where `hook install codex` writes none, so Codex may "
                                     "not run it for every event"))
    known = (*hook_entry(codex_hooks.PRE_TOOL_USE, [], "win32"), "async")
    unknown = [key for key in handler if key not in known] + [key for key in group if key not in ("matcher", "hooks")]
    for key in unknown[:MAX_SHOWN_DIFFERENCES]:
        problems.append(("warn", f"it has \"{printable(key, limit=40)}\", a field `hook install codex` does not "
                                 "write, which may decide whether or how Codex runs the entry"))
    return problems


def _line_problems(key: str, line: Any, runs_here: bool, platform: str | None) -> list[Finding]:
    """What is wrong with one command line of an entry: "fail" for the line Codex runs on this system, "warn"
    for the other one."""
    words = line_words(line, platform) if isinstance(line, str) else None
    if words is None or not hosts.runs_our_hook(words, HOST):
        where = ("which is the line Codex runs on this system, so the hook does not run here or its answer is "
                 "lost" if runs_here else "which Codex runs on another system: the hook does not run there or its "
                 "answer is lost")
        return [("fail" if runs_here else "warn",
                 f"its \"{key}\" is not the command line `hook install codex` writes (it does not start "
                 f"agent-sentinel's hook, or more than the hook's command is on the line), {where}")]
    return [("warn", f"its \"{key}\" {problem}") for problem in _words_problems(words, platform)]


def _words_problems(words: list[str], platform: str | None) -> list[str]:
    """What the words of a line that runs the hook hold that hosts.hook_words does not write."""
    from . import home
    from .wrapping import ISOLATED_MODULE, PLAIN_MODULE, command_start

    problems = []
    start = command_start(words) or 0
    if words[1:start] not in (ISOLATED_MODULE, PLAIN_MODULE):
        problems.append("starts agent-sentinel another way than `hook install codex` writes (the full path of a "
                        "Python, then -I -m agent_sentinel)")
    elif not home.is_absolute(words[0], platform):
        problems.append(f"starts {printable(words[0], limit=120)} by name and not by its full path, so whatever has "
                        "that name first on PATH would run")
    rest, unknown, at = words[start + 2:], [], 0
    while at < len(rest):
        if rest[at] in WRITTEN_OPTIONS and at + 1 < len(rest):
            at += 2
            continue
        if rest[at] not in WRITTEN_SWITCHES:
            unknown.append(printable(rest[at], limit=40))
        at += 1
    if "--monitor" in rest:
        problems.append("runs in monitor mode (--monitor): it records what the policy would block and blocks nothing")
    if unknown:
        problems.append("has words `hook install codex` does not write "
                        f"({', '.join(unknown[:MAX_SHOWN_DIFFERENCES])})")
    return problems


# ---- hook install codex, hook uninstall codex ------------------------------------------------------

def install(args: Any) -> int:
    """`agent-sentinel hook install codex`: print the hooks, or show (and with --apply make) the change to a
    hooks.json; with --managed --out FILE, write them as a new file for an administrator."""
    from . import audit_chain, cli_hook, home

    if args.scan_subagent_reports:
        raise CommandError("--scan-subagent-reports is for Claude Code; Codex's hooks see a subagent's own tool calls")
    if args.apply and args.settings is None:
        raise CommandError(f"--apply needs --settings FILE: the {HOOKS_FILE} to change, such as {hook_files()[0]}")
    managed_file = _managed_target(args)
    policy_path = full_path(args.policy)
    policy = load_policy(policy_path)
    if policy is None:
        return EXIT_ERROR
    folder = None if (args.audit and args.state_dir) else home.home_folder()
    audit = full_path(args.audit) if args.audit else str(home.audit_file(folder))
    state = full_path(args.state_dir) if args.state_dir else str(home.hook_state_folder(folder))
    key_file = full_path(args.audit_key_file) if args.audit_key_file else None
    if key_file is not None:
        try:
            audit_chain.read_key_file(key_file)  # the same checks the hook makes, so a bad key is found now
        except audit_chain.AuditKeyError as exc:
            raise CommandError(f"cannot use --audit-key-file {printable(key_file, limit=200)}: {exc}") from exc
    python = cli_hook.this_python()
    words = [os.path.abspath(sys.executable), *hosts.hook_words(
        HOST, python.isolated, policy_path, audit, state, log_args=not args.no_log_args,
        audit_options=cli_hook.audit_options(key_file, args.audit_required, args.audit_max_bytes,
                                             monitor=getattr(args, "monitor", False)))]
    hooks = hook_groups(words, scan_all_results=args.scan_all_results)
    _print_header(policy_path, policy, audit, state, args)
    if managed_file is not None:
        return _write_managed(managed_file, hooks)
    if args.settings is None:
        _print_snippet(hooks, policy_path)
    else:
        files = {"policy": policy_path, "audit log": audit, "state folder": state}
        if key_file is not None:
            files["audit key file"] = key_file
        _change_file(Path(full_path(args.settings)), hooks, args.apply, files)
    _warn_about_python(words[0], python)
    return EXIT_OK


def uninstall(args: Any) -> int:
    """`agent-sentinel hook uninstall codex --settings FILE`: take agent-sentinel's entries out of a hooks.json."""
    return _change_file(Path(full_path(args.settings)), {}, args.apply, {})


def _managed_target(args: Any) -> Path | None:
    """The file `--managed --out FILE` writes, or None without --managed. Never a place Codex reads from."""
    if not args.managed:
        if args.out is not None:
            raise CommandError("--out is the file of --managed; without --managed the hooks are printed, or added "
                               "to --settings FILE")
        return None
    if not args.out:
        raise CommandError("--managed needs --out FILE: agent-sentinel writes the hooks to a file you name, never "
                           "to the system folder Codex reads them from")
    if args.settings is not None:
        raise CommandError("--managed writes a new file (--out FILE); it takes neither --settings nor --apply")
    path = full_path(args.out)
    for spelling in (args.out, path, os.path.realpath(path)):
        if is_system_location(spelling):
            raise CommandError(f"--out {printable(path, limit=300)} is in the folder Codex reads the system's hooks "
                               "from. agent-sentinel does not write there: give --out a file elsewhere, and have an "
                               "administrator put it in place")
    return Path(path)


def _write_managed(path: Path, hooks: dict[str, Any]) -> int:
    """Write the hooks as a new hooks.json, and say where an administrator must put it and why."""
    if not path.parent.is_dir():
        raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another --out")
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as handle:  # "x": never over a file that exists
            handle.write(json.dumps({"hooks": hooks}, indent=2) + "\n")
    except FileExistsError:
        raise CommandError(f"{path} already exists, and agent-sentinel does not overwrite a file; give another "
                           "--out, or move that file away first") from None
    except OSError as exc:
        raise CommandError(f"cannot write {path}: {exc.strerror or exc}") from exc
    print(f"\nWrote {shown_path(path)}: the hooks as a Codex {HOOKS_FILE}. It does nothing where it is.")
    print(f"\nAn administrator must put it where Codex reads the system's hooks, as {HOOKS_FILE}:")
    print(f"  Windows       %ProgramData%\\{WINDOWS_SYSTEM_FOLDER[0]}\\{WINDOWS_SYSTEM_FOLDER[1]}\\{HOOKS_FILE}")
    print(f"  macOS, Linux  {SYSTEM_FOLDER}/{HOOKS_FILE}")
    print(f"If a {HOOKS_FILE} is already there, merge the \"hooks\" of this file into it by hand; do not replace it.")
    print("\nWhy: Codex counts the system's hooks as managed. They run without the approval in /hooks that every "
          "other hook needs, and a user cannot switch them off there. Only an administrator should be able to "
          "change the file or its folder.")
    print("What it does not do: the hooks name this account's policy, audit log and state folder, and this Python. "
          "Another user's Codex runs the same entries, and every call of theirs is refused unless their account "
          "can use those files.")
    print("\nNext: once the file is in place, take agent-sentinel's entries out of your own hooks.json (agent-sentinel "
          "hook uninstall codex --settings FILE --apply), start a new Codex session, and run agent-sentinel doctor.")
    return EXIT_OK


def _print_header(policy_path: str, policy: Any, audit: str, state: str, args: Any) -> None:
    scanned = "every tool returns" if args.scan_all_results else "MCP tools return (mcp__*)"
    print(f"Codex CLI hooks: agent-sentinel checks every tool call Codex hands its hooks before it runs, and what "
          f"{scanned}.")
    print("                 Written from Codex's documentation and source (0.173.0); not run against Codex.")
    warnings = policy.warnings()
    note = f"; {len(warnings)} warning(s): agent-sentinel validate {shown_path(policy_path)}" if warnings else ""
    rules = f"default {policy.default}, {len(policy.tools)} tool rule(s){note}"
    print(f"Policy:        {shown_path(policy_path)} ({rules})")
    print("               Tools have Codex's names: Bash (its shell tool), apply_patch (every file write, judged by "
          "the argument \"paths\"), mcp__<server>__<tool>.")
    blocked = [tool for tool in (codex_hooks.SHELL_TOOL, codex_hooks.PATCH_TOOL)
               if policy.tool_level_action(tool) == "block"]
    if blocked:
        print(f"  Warning: the policy blocks Codex's own tools {', '.join(blocked)} (it has no rule that allows "
              "them). `agent-sentinel init --template codex` writes a policy with rules for them.")
    if policy.may_ask():
        print("  Warning: the policy has rules that ask a person. Codex cannot ask a person from a hook, so every "
              "call such a rule asks about is refused.")
    if any(rule.sources is not None for rule in policy.tools):
        print("  Warning: the policy has rules with \"sources\". Codex does not say where an MCP server comes from, "
              "so those rules refuse every call.")
    if policy.secrets_in_results == "redact":
        print("  Note: secrets.in_results is \"redact\". Codex takes no changed result from a hook, so a result "
              "that holds a secret is withheld whole.")
    if sys.platform == "win32":
        print("  Note: Codex calls its shell tool Bash on every system and does not say which shell runs the "
              "command. On Windows the hook reads each command as bash, PowerShell and cmd would run it: what any "
              "of them finds counts, and a command one of them cannot read is refused where the policy refuses "
              "unreadable commands.")
    print(f"Audit log:     {shown_path(audit)} (its records carry \"server\": \"{HOST.name}\")")
    print(f"Session state: {shown_path(state)} (keep it out of the agent's reach)")
    print(f"Needs Codex {version_text(ON_FAILURE_SINCE)} or later: with \"{ON_FAILURE}\": \"{BLOCK}\", a hook that "
          "cannot start, crashes or times out blocks the call. Older versions let the call run. The field is in "
          "Codex's source and not in its documentation, so it may change.")
    if not args.managed:
        print("Codex skips a hook until you approve it: after installing, open Codex and approve the entries with "
              "/hooks. Any change to an entry needs a new approval. `agent-sentinel doctor` says what it finds.")


def _print_snippet(hooks: dict[str, Any], policy_path: str) -> None:
    user_file, project_file = hook_files()
    print(f'\nAdd this to a Codex {HOOKS_FILE}, merged with any "hooks" it already has:')
    for line in json.dumps({"hooks": hooks}, indent=2).splitlines():
        print(printable(line, limit=5000))
    print("\nWhich file:")
    print(f"  {shown_path(user_file):40}  for you, in every project")
    print(f"  {project_file:40}  for one project (Codex reads it only in a project it trusts)")
    print("Or let agent-sentinel merge it into one (it shows the change first; --apply writes it, after a backup):")
    print(f"  agent-sentinel hook install codex --policy {shown_path(policy_path)} --settings {shown_path(user_file)}")


def _change_file(path: Path, hooks: dict[str, list[dict[str, Any]]], apply: bool, files: dict[str, str]) -> int:
    """Show, and with `apply` make, the change that leaves `hooks` as agent-sentinel's only entries in a hooks.json.

    With no hooks, that takes them out (uninstall). Every other entry, and
    every other byte of the file, is kept (config_file.py); a file that is
    not strict JSON, or whose "hooks" is not an object, is refused.
    """
    import difflib

    from . import cli_hook
    from .config_file import create_config, read_config, with_top_level_value, write_config
    from .leaks import redact_value

    removing = not hooks
    if is_system_location(str(path)) or is_system_location(os.path.realpath(path)):
        raise CommandError(f"{path} is in the folder Codex reads the system's hooks from, which agent-sentinel does "
                           "not write to; see hook install codex --managed")
    config = None
    if path.exists() or path.is_symlink():
        config = read_config(path, for_writing=True)
        old = config.document.get("hooks")
    elif removing:
        raise CommandError(f"there is no file at {path}")
    elif not path.parent.is_dir():
        raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another --settings")
    else:
        old = None
    new = cli_hook.merged_hooks(old, hooks, is_ours)
    print(f"\nHooks file: {shown_path(path)}" + ("" if config is not None else " (does not exist yet; it would be "
                                                                           "created)"))
    _warn_about_project(path, files)
    if new == (old if old is not None else {}) or new == old:
        print("agent-sentinel has no entry in it. Nothing to change." if removing else
              "The hooks are already in it, exactly as shown. Nothing to change.")
        return EXIT_OK
    print('\nThe change (only "hooks" changes; the rest of the file is kept as it is):')
    shown_old = json.dumps(redact_value(old if old is not None else {}), indent=2, ensure_ascii=False)
    shown_new = json.dumps(redact_value(new), indent=2, ensure_ascii=False)
    for line in difflib.unified_diff(shown_old.splitlines(), shown_new.splitlines(), fromfile="hooks (now)",
                                     tofile="hooks (without agent-sentinel)" if removing else
                                     "hooks (with agent-sentinel)", lineterm="", n=2):
        print(printable(line, limit=1000))
    if not apply:
        print("\nNothing was changed. To make this change, run the same command with --apply.")
        return EXIT_OK
    if not removing:
        for folder in cli_hook._make_folders(files["audit log"], files["state folder"]):
            print(f"Created the folder {shown_path(folder)}")
    if config is None:
        create_config(path, json.dumps({"hooks": new}, indent=2) + "\n")
        print(f"\nCreated {shown_path(path)}.")
    else:
        backup = write_config(config, with_top_level_value(config, "hooks", new))
        print(f"\nBackup of the original: {shown_path(backup)}")
        print(f"Wrote {shown_path(path)}.")
    if removing:
        print("agent-sentinel's entries are out of the file; every other entry is as it was.")
    else:
        print("Next: open Codex and approve the new entries with /hooks (until then Codex skips them without a "
              "word), then run agent-sentinel doctor, and try a call the policy blocks.")
        print(f"To undo: agent-sentinel hook uninstall codex --settings {shown_path(path)} --apply")
    return EXIT_OK


def _warn_about_project(hooks_file: Path, files: dict[str, str]) -> None:
    """For a project's hooks.json (<project>/.codex/...): say so if the policy or the state is in that project."""
    if hooks_file.parent.name.lower() != FOLDER or not files:
        return
    from .clients import inside_folder

    user = codex_home()
    if user is not None and inside_folder(hooks_file.parent, user) and inside_folder(user, hooks_file.parent):
        return  # the user's own folder, not a project's
    project = hooks_file.parent.parent
    exposed = [what for what, path in files.items() if inside_folder(path, project)]
    if exposed:
        print(f"Warning: the {', the '.join(exposed)} would be inside the project folder, where the agent's own tools "
              "may be able to change them (and so switch the protection off). Keep them in the agent-sentinel home "
              "folder.")


def _warn_about_python(python: str, check: Any) -> None:
    """Say so if the hooks could not start agent-sentinel the safe way, or at all."""
    from . import __version__
    from .cli_common import INSTALL_COMMAND

    shown = printable(python, limit=200)
    if check.version is None:
        print(f"\nWarning: {shown} cannot import agent_sentinel when started from another folder, so the hooks would "
              f"fail, and with \"{ON_FAILURE}\": \"{BLOCK}\" Codex {version_text(ON_FAILURE_SINCE)} and later block "
              f"every tool call. Install the package for that Python first ({INSTALL_COMMAND}, run with that "
              "Python; see Install in the README).")
        return
    if not check.isolated:
        print(f"\nWarning: {shown} finds agent_sentinel only in your own site-packages (pip install --user), which "
              "Python's isolated mode (-I) leaves out. So the hooks start it without -I, and a folder named "
              "agent_sentinel in the project Codex works in would run instead. Install the package for all users "
              "or in a virtual environment, then install the hooks again.")
    if check.version != __version__:
        print(f"\nWarning: {shown} has agent-sentinel {printable(check.version, limit=20)} installed, not "
              f"{__version__} (this command); the hooks need {__version__}.")


# ---- a small, strict TOML reader -------------------------------------------------------------------

class TomlUnreadable(ValueError):
    """A TOML text this reader cannot read with certainty. Whoever asked then cannot tell what the file says."""


class _Other:
    """A TOML value this reader does not need: a number, a date, a text of several lines. Never equal to anything."""

    def __repr__(self) -> str:
        return "<a value doctor does not read>"


OTHER = _Other()
_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
_ESCAPES = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", "e": "\x1b", '"': '"', "\\": "\\"}
_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}
_PLAIN_VALUE = re.compile(r"[0-9A-Za-z_+\-:. ]+")


def read_toml(text: str) -> dict[str, Any]:
    """The tables of a TOML document, for the few values doctor asks about. TomlUnreadable for anything unsure.

    Read in full: tables ([a.b]), arrays of tables ([[a.b]]), dotted and
    quoted keys, texts of one line (both kinds, with their escapes), true
    and false, arrays and inline tables. A number, a date or a text of
    several lines is kept as OTHER: it is there, and nothing here needs what
    it says. Strict: a key or a table written twice, a line that is none of
    these, text longer than MAX_TOML_BYTES or nested deeper than
    MAX_TOML_DEPTH is unreadable, so that no value is taken from a file this
    reader may have misread.
    """
    if len(text) > MAX_TOML_BYTES:
        raise TomlUnreadable(f"it is larger than {MAX_TOML_BYTES} characters")
    return _TomlReader(text.replace("\r\n", "\n")).document()


class _TomlReader:
    def __init__(self, text: str) -> None:
        self.text = text
        self.at = 0
        self.root: dict[str, Any] = {}
        self.declared: set[int] = set()  # the tables a [header] has named, each at most once
        self.closed: set[int] = set()  # inline tables and what dotted keys made: no [header] may reopen them

    def fail(self, why: str) -> TomlUnreadable:
        line = self.text.count("\n", 0, self.at) + 1
        return TomlUnreadable(f"line {line}: {why}")

    def peek(self, length: int = 1) -> str:
        return self.text[self.at:self.at + length]

    def blanks(self) -> None:
        while self.peek() in (" ", "\t") and self.peek():
            self.at += 1

    def end_of_line(self) -> None:
        """What may follow a header or a value on its line: blanks, a comment, the line's end."""
        self.blanks()
        if self.peek() == "#":
            end = self.text.find("\n", self.at)
            self.at = len(self.text) if end < 0 else end
        if self.peek() not in ("", "\n"):
            raise self.fail("more text where the line should end")
        self.at += 1

    def document(self) -> dict[str, Any]:
        table = self.root
        while self.at < len(self.text):
            self.blanks()
            ch = self.peek()
            if ch in ("", "\n", "#"):
                self.end_of_line()
            elif ch == "[":
                table = self.header()
            else:
                keys = self.keys()
                self.blanks()
                if self.peek() != "=":
                    raise self.fail("a key without \"=\"")
                self.at += 1
                self.blanks()
                self.assign(table, keys, self.value(0))
                self.end_of_line()
        return self.root

    def header(self) -> dict[str, Any]:
        many = self.peek(2) == "[["
        self.at += 2 if many else 1
        self.blanks()
        keys = self.keys()
        self.blanks()
        if self.peek(2 if many else 1) != ("]]" if many else "]"):
            raise self.fail("a table header that does not close")
        self.at += 2 if many else 1
        self.end_of_line()
        table = self.root
        for key in keys[:-1]:
            table = self.descend(table, key)
        last = keys[-1]
        if many:
            items = table.setdefault(last, [])
            if not isinstance(items, list) or id(items) in self.closed:
                raise self.fail(f"{printable(last, limit=60)} is written both as a list of tables and "
                                "as something else")
            items.append({})
            return items[-1]
        found = table.setdefault(last, {})
        if not isinstance(found, dict) or id(found) in self.declared or id(found) in self.closed:
            raise self.fail(f"the table {printable(last, limit=60)} is written twice, or is not a table")
        self.declared.add(id(found))
        return found

    def descend(self, table: dict[str, Any], key: str) -> dict[str, Any]:
        """The table under `key`, made if missing; the last one of a list of tables."""
        found = table.setdefault(key, {})
        if isinstance(found, list) and found and isinstance(found[-1], dict) and id(found) not in self.closed:
            found = found[-1]
        if not isinstance(found, dict) or id(found) in self.closed:
            raise self.fail(f"{printable(key, limit=60)} is not a table")
        return found

    def assign(self, table: dict[str, Any], keys: list[str], value: Any) -> None:
        for key in keys[:-1]:
            table = self.descend(table, key)
        if keys[-1] in table:
            raise self.fail(f"the key {printable(keys[-1], limit=60)} is written twice")
        table[keys[-1]] = value

    def keys(self) -> list[str]:
        """A key, or several joined with dots: bare (letters, digits, "_", "-") or in either kind of quotes."""
        keys = []
        while True:
            ch = self.peek()
            if ch == '"':
                keys.append(self.basic_text())
            elif ch == "'":
                keys.append(self.literal_text())
            else:
                found = _BARE_KEY.match(self.text, self.at)
                if found is None:
                    raise self.fail("a key was expected")
                keys.append(found.group())
                self.at = found.end()
            self.blanks()
            if self.peek() != ".":
                return keys
            self.at += 1
            self.blanks()
            if len(keys) > MAX_TOML_DEPTH:
                raise self.fail("a key of too many parts")

    def basic_text(self) -> str:
        """A text in double quotes, on one line, with TOML's escapes read."""
        self.at += 1
        parts = []
        while True:
            ch = self.peek()
            if ch in ("", "\n"):
                raise self.fail("a text that does not close on its line")
            self.at += 1
            if ch == '"':
                return "".join(parts)
            if ch != "\\":
                parts.append(ch)
                continue
            escape = self.peek()
            self.at += 1
            if escape in _ESCAPES:
                parts.append(_ESCAPES[escape])
            elif escape in _HEX_ESCAPES:
                digits = self.peek(_HEX_ESCAPES[escape])
                self.at += len(digits)
                try:
                    if len(digits) != _HEX_ESCAPES[escape]:
                        raise ValueError
                    parts.append(chr(int(digits, 16)))
                except (ValueError, OverflowError):
                    raise self.fail("an escape that names no character") from None
            else:
                raise self.fail("an escape TOML does not have")

    def literal_text(self) -> str:
        """A text in single quotes, on one line: exactly what is written."""
        end = self.text.find("'", self.at + 1)
        if end < 0 or "\n" in self.text[self.at:end]:
            raise self.fail("a text that does not close on its line")
        found = self.text[self.at + 1:end]
        self.at = end + 1
        return found

    def long_text(self, quote: str) -> Any:
        """A text of several lines: passed over to its end, and not read."""
        self.at += 3
        while True:
            end = self.text.find(quote, self.at)
            if end < 0:
                raise self.fail("a text of several lines that does not close")
            if quote == '"""':
                slashes = len(self.text[self.at:end]) - len(self.text[self.at:end].rstrip("\\"))
                if slashes % 2:  # the quote is escaped: the text goes on
                    self.at = end + 1
                    continue
            self.at = end + 3
            while self.peek() == quote[0]:  # up to two quotes may stand right before the closing three
                self.at += 1
            return OTHER

    def value(self, depth: int) -> Any:
        if depth > MAX_TOML_DEPTH:
            raise self.fail("values nested too deeply")
        ch = self.peek()
        if self.peek(3) in ('"""', "'''"):
            return self.long_text(self.peek(3))
        if ch == '"':
            return self.basic_text()
        if ch == "'":
            return self.literal_text()
        if ch == "[":
            return self.array(depth)
        if ch == "{":
            return self.inline_table(depth)
        found = _PLAIN_VALUE.match(self.text, self.at)
        if found is None:
            raise self.fail("a value was expected")
        self.at = found.end()
        word = found.group().strip()
        if word in ("true", "false"):
            return word == "true"
        if not word or not (word[0].isdigit() or word[0] in "+-" or word in ("inf", "nan")):
            raise self.fail("a value that is no TOML value")
        return OTHER

    def between_items(self) -> None:
        """Inside an array or an inline table: blanks, line ends and comments mean nothing."""
        while True:
            self.blanks()
            if self.peek() == "#":
                end = self.text.find("\n", self.at)
                self.at = len(self.text) if end < 0 else end
            elif self.peek() == "\n":
                self.at += 1
            else:
                return

    def array(self, depth: int) -> list[Any]:
        self.at += 1
        items: list[Any] = []
        self.closed.add(id(items))
        while True:
            self.between_items()
            if self.peek() == "]":
                self.at += 1
                return items
            if self.peek() == "":
                raise self.fail("a list that does not close")
            items.append(self.value(depth + 1))
            self.between_items()
            if self.peek() == ",":
                self.at += 1
            elif self.peek() != "]":
                raise self.fail("a list whose items are not separated by commas")

    def inline_table(self, depth: int) -> dict[str, Any]:
        self.at += 1
        table: dict[str, Any] = {}
        while True:
            self.between_items()
            if self.peek() == "}":
                self.at += 1
                self._close(table)
                return table
            if self.peek() == "":
                raise self.fail("an inline table that does not close")
            keys = self.keys()
            self.blanks()
            if self.peek() != "=":
                raise self.fail("a key without \"=\"")
            self.at += 1
            self.blanks()
            self.assign(table, keys, self.value(depth + 1))
            self.between_items()
            if self.peek() == ",":
                self.at += 1
            elif self.peek() != "}":
                raise self.fail("an inline table whose entries are not separated by commas")

    def _close(self, table: dict[str, Any]) -> None:
        self.closed.add(id(table))
        for item in table.values():
            if isinstance(item, dict):
                self._close(item)


def read_toml_file(path: str | Path) -> tuple[dict[str, Any] | None, str | None]:
    """A TOML file's tables, or why it could not be read: (tables, None), ({}, None) for a file that is not
    there, (None, why) for one that cannot be read with certainty."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_TOML_BYTES + 1)
    except FileNotFoundError:
        return {}, None
    except OSError as exc:
        return None, f"it cannot be opened ({exc.strerror or type(exc).__name__})"
    if len(raw) > MAX_TOML_BYTES:
        return None, f"it is larger than {MAX_TOML_BYTES} bytes"
    try:
        return read_toml(raw.decode("utf-8-sig")), None
    except UnicodeDecodeError:
        return None, "it is not UTF-8 text"
    except (TomlUnreadable, RecursionError) as exc:
        return None, f"doctor's TOML reader cannot read it with certainty ({printable(exc, limit=120)})"


# ---- what the files say ----------------------------------------------------------------------------

TRUSTED_ON_RECORD = "an approval is on record"
NOT_TRUSTED = "not trusted"
SWITCHED_OFF = "switched off"
CANNOT_TELL = "cannot tell"


def event_label(event: str) -> str:
    """An event's name as Codex writes it in a hook's state key: PreToolUse -> pre_tool_use."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", event).lower()


def _same_file(written: str, path: str) -> bool:
    """Whether two spellings of a path name one file, as far as their text says: separators, a \\\\?\\ prefix and,
    on a path with a drive, the case of letters aside."""
    def plain(text: str) -> str:
        text = text.replace("\\", "/")
        if text.startswith("//?/"):
            text = text[4:]
        return text.lower() if text[1:2] == ":" else text

    return plain(written) == plain(path)


def trust_state(config: dict[str, Any] | None, hooks_file: str, event: str, group: int, handler: int) -> str:
    """What the user's config.toml proves about one hook entry: one of the four words above.

    Codex keeps a hook's state under [hooks.state."<file>:<event>:<group>:<handler>"]:
    `trusted_hash` once the user approved it in /hooks, `enabled = false`
    once the user switched it off there. A hash on record says that an
    approval was given for the entry at that place; whether it is for the
    entry as it is now only Codex can tell, by a hash this does not compute.
    """
    if config is None:
        return CANNOT_TELL
    hooks = config.get("hooks", {})
    state = hooks.get("state", {}) if isinstance(hooks, dict) else None
    if not isinstance(state, dict):
        return CANNOT_TELL
    wanted = (event_label(event), str(group), str(handler))
    found = None
    for key, value in state.items():
        parts = key.rsplit(":", 3)
        if len(parts) == 4 and tuple(parts[1:]) == wanted and _same_file(parts[0], hooks_file):
            if found is not None or not isinstance(value, dict):
                return CANNOT_TELL  # two spellings of one entry, or a state that is no table
            found = value
    if found is None:
        return NOT_TRUSTED
    enabled, trusted = found.get("enabled"), found.get("trusted_hash")
    if not isinstance(enabled, (bool, type(None))) or not isinstance(trusted, (str, type(None))):
        return CANNOT_TELL
    if enabled is False:
        return SWITCHED_OFF
    return TRUSTED_ON_RECORD if trusted else NOT_TRUSTED


def feature_switch(tables: dict[str, Any] | None) -> bool | None | str:
    """What a config.toml or requirements.toml says of the hooks feature: True, False, None (nothing), or
    CANNOT_TELL. `hooks` is the key; `codex_hooks` is its older name, and either one set to false is "off"."""
    if tables is None:
        return CANNOT_TELL
    features = tables.get("features", {})
    if not isinstance(features, dict):
        return CANNOT_TELL
    values = [features[key] for key in ("hooks", "codex_hooks") if key in features]
    if any(not isinstance(value, bool) for value in values):
        return CANNOT_TELL
    if False in values:
        return False
    return True if values else None


def profile_switches(tables: dict[str, Any] | None) -> tuple[str | None, list[str], list[str]]:
    """What a config.toml's profiles say of the hooks feature: (the profile the file selects with `profile`,
    or None; the profiles whose [profiles.NAME.features] sets hooks, or codex_hooks, to false; the profiles
    whose features cannot be read with certainty).

    Whether Codex takes the switch from a profile is NOT confirmed, so each one counts as "may switch the
    hooks off". A `profile` that is no text, or a `profiles` that is no table, is in the last list as "".
    """
    if tables is None:
        return None, [], []
    selected, profiles = tables.get("profile"), tables.get("profiles", {})
    off: list[str] = []
    unsure: list[str] = []
    if selected is not None and not isinstance(selected, str) or not isinstance(profiles, dict):
        unsure.append("")
    for name, profile in profiles.items() if isinstance(profiles, dict) else ():
        switch = feature_switch(profile) if isinstance(profile, dict) else CANNOT_TELL
        if switch is False:
            off.append(name)
        elif switch == CANNOT_TELL:
            unsure.append(name)
    return selected if isinstance(selected, str) else None, off, unsure


def managed_only(tables: dict[str, Any] | None) -> bool | str:
    """Whether a requirements.toml lets only managed hooks run (allow_managed_hooks_only), or CANNOT_TELL.

    Looked for at the top of the file and in its [hooks] table: the page that names the key does not say where.
    """
    if tables is None:
        return CANNOT_TELL
    hooks = tables.get("hooks")
    values = [tables.get("allow_managed_hooks_only"),
              hooks.get("allow_managed_hooks_only") if isinstance(hooks, dict) else None]
    values = [value for value in values if value is not None]
    if any(not isinstance(value, bool) for value in values):
        return CANNOT_TELL
    return True in values


def our_entries(document: Any) -> tuple[list[tuple[str, int, int, dict[str, Any], dict[str, Any]]], bool]:
    """agent-sentinel's entries in a hooks.json document: (event, group index, handler index, group, handler),
    and whether the file has more entries than are looked at."""
    from .control_plane import MAX_HOOK_ENTRIES

    hooks = document.get("hooks") if isinstance(document, dict) else None
    if not isinstance(hooks, dict):
        return [], False
    found, seen = [], 0
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        for group_index, group in enumerate(groups):
            handlers = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(handlers, list):
                continue
            for handler_index, handler in enumerate(handlers):
                seen += 1
                if seen > MAX_HOOK_ENTRIES:
                    return found, True
                if is_ours(handler):
                    found.append((event, group_index, handler_index, group, handler))
    return found, False


def version_text(version: tuple[int, ...]) -> str:
    """A Codex version as it is written: 0.173.0."""
    return ".".join(str(part) for part in version)


def doctor_lines(version: tuple[int, int, int] | None = None, environ: Mapping[str, str] | None = None,
                 cwd: str | Path | None = None, platform: str | None = None,
                 system: str | None = None) -> list[Finding]:
    """What doctor says about agent-sentinel's Codex hooks; nothing where Codex has not been used. Read-only.

    `system` stands in for the system's folder in tests (system_folder otherwise); `version` is Codex's,
    when the operator gave it. Codex is never started.
    """
    from .config_file import ConfigError, read_config

    environ = os.environ if environ is None else environ
    if not codex_present(environ, cwd, platform):
        return []
    user = codex_home(environ, platform)
    system = system_folder(environ, platform) if system is None else system
    lines: list[Finding] = []
    places: list[tuple[str, str, str]] = []  # (what, the hooks.json, the layer)
    if user is None:
        lines.append(("warn", f"{HOME_VARIABLE} is set to something that is no full path, so doctor cannot tell "
                              f"which folder Codex reads {HOOKS_FILE} and {CONFIG_FILE} from"))
    else:
        places.append(("your own", str(user / HOOKS_FILE), "user"))
    project = str(Path(cwd if cwd is not None else os.getcwd()) / FOLDER / HOOKS_FILE)
    if not any(_same_file(project, path) for _, path, _ in places):  # run in the user's own folder: one file
        places.append(("this project's", project, "project"))
    if system is not None:
        places.append(("the system's", _joined(system, HOOKS_FILE), "system"))
    found: list[tuple[str, str, str, list[Any]]] = []
    unread = []
    for what, path, layer in places:
        if not os.path.lexists(path):
            continue
        try:
            entries, more = our_entries(read_config(Path(path)).document)
        except ConfigError as exc:
            unread.append(printable(path, limit=300))
            lines.append(("warn", f"{printable(path, limit=300)} cannot be read with certainty "
                                  f"({printable(str(exc).splitlines()[0], limit=200)}), so doctor cannot tell "
                                  "whether hooks are in it"))
            continue
        if more:
            lines.append(("warn", f"{printable(path, limit=300)} has more hook entries than doctor reads, so the "
                                  "rest were not looked at"))
        if entries:
            found.append((what, path, layer, entries))
    if not found:
        lines.append(("warn" if unread else "info",
                      f"no agent-sentinel hook was found in Codex's {HOOKS_FILE} files "
                      f"({', '.join(printable(path, limit=300) for _, path, _ in places)}). To check tool calls "
                      "inside Codex: agent-sentinel hook install codex --policy POLICY"))
        return lines
    config, why = read_toml_file(user / CONFIG_FILE) if user is not None else (None, f"{HOME_VARIABLE} is unusable")
    requirements, why_not = read_toml_file(_joined(system, REQUIREMENTS_FILE)) if system is not None else ({}, None)
    if config is None:
        # A file that can switch every hook off, and that holds each hook's approval. Only an administrator's
        # pin, with every entry in the system's file, leaves nothing for it to decide.
        pinned = feature_switch(requirements) is True and all(layer == "system" for _, _, layer, _ in found)
        lines.append(("warn" if pinned else "fail",
                      f"Codex's {CONFIG_FILE} cannot be read: {why}. So doctor cannot tell whether the hooks are "
                      "approved, or whether hooks are switched off. Repair the file"))
    if requirements is None:
        lines.append(("fail", f"the system's {REQUIREMENTS_FILE} cannot be read: {why_not}. So doctor cannot tell "
                              "whether an administrator switched hooks off or allows only managed hooks"))
    lines += _switch_lines(config, requirements, any(layer == "system" for _, _, layer, _ in found))
    checked = False
    for what, path, layer, entries in found:
        lines += _file_lines(what, path, layer, entries, config, platform)
        passed = list(dict.fromkeys(entry[0] for entry in entries if entry[0] in codex_hooks.PASSED_EVENTS))
        if passed:
            lines.append(("warn", f"{what} {printable(path, limit=300)} runs agent-sentinel's hook on "
                                  f"{', '.join(printable(event, limit=40) for event in passed)}, which it does not "
                                  "judge: such an event passes, with an audit note. Remove those entries"))
        checked = checked or any(entry[0] == codex_hooks.PRE_TOOL_USE for entry in entries)
    if not checked:
        lines.append(("fail", "none of agent-sentinel's entries is under PreToolUse, so no tool call is checked "
                              "before it runs. Install the hooks again: agent-sentinel hook install codex"))
    lines += _version_lines(version)
    lines.append(("info", "doctor looks for agent-sentinel's entries in hooks.json files only: it does not see hooks "
                          "written inline in a config.toml, switches set by device management or Codex's cloud, a "
                          "project's own config.toml, or whether Codex was started with "
                          "--dangerously-bypass-hook-trust. The hooks of the plugins in Codex's plugin cache are "
                          "listed under \"Plugins and extensions\", which cannot tell whether Codex trusts them. "
                          "Codex's hooks do not cover its hosted tools (web search), input sent to a running "
                          "command, or cloud tasks. This adapter was written from Codex's documentation and source "
                          f"({version_text(WRITTEN_AGAINST)}) and has not run against Codex"))
    return lines


def _joined(folder: str, name: str) -> str:
    return folder.rstrip("\\/") + ("\\" if "\\" in folder else "/") + name


def _switch_lines(config: dict[str, Any] | None, requirements: dict[str, Any] | None,
                  in_system_file: bool) -> list[Finding]:
    """The switches that turn hooks off whatever is installed: the user's, and an administrator's."""
    lines: list[Finding] = []
    own, forced = feature_switch(config), feature_switch(requirements)
    if forced is False:
        lines.append(("fail", f"the system's {REQUIREMENTS_FILE} has [features] hooks = false: an administrator "
                              "switched every hook off, agent-sentinel's too"))
    elif forced is True:
        lines.append(("ok", f"the system's {REQUIREMENTS_FILE} has [features] hooks = true: hooks are pinned on, and "
                            "a user's config.toml cannot switch them off"))
    elif forced == CANNOT_TELL and requirements is not None:
        lines.append(("fail", f"[features] in the system's {REQUIREMENTS_FILE} is not what doctor can read, so it "
                              "cannot tell whether hooks are switched off there"))
    if own is False and forced is not True:
        lines.append(("fail", f"Codex's {CONFIG_FILE} has [features] hooks = false (or its older name, codex_hooks): "
                              "Codex runs no hook, agent-sentinel's included. Remove the line"))
    elif own == CANNOT_TELL and config is not None and forced is not True:
        lines.append(("fail", f"[features] in Codex's {CONFIG_FILE} is not what doctor can read, so it cannot tell "
                              "whether hooks are switched off"))
    if forced is not True:
        lines += _profile_lines(config)
    only = managed_only(requirements)
    if only is True and not in_system_file:
        lines.append(("fail", f"the system's {REQUIREMENTS_FILE} has allow_managed_hooks_only = true: Codex skips "
                              "every hook that is not managed, and agent-sentinel's are in no managed file. An "
                              "administrator can install them there: agent-sentinel hook install codex --managed"))
    elif only == CANNOT_TELL and requirements is not None:
        lines.append(("warn" if in_system_file else "fail",
                      f"allow_managed_hooks_only in the system's {REQUIREMENTS_FILE} is not what doctor can read, so "
                      "it cannot tell whether only managed hooks run"))
    return lines


def _profile_lines(config: dict[str, Any] | None) -> list[Finding]:
    """The profiles of the user's config.toml that may switch hooks off: a failure for the one the file selects."""
    selected, off, unsure = profile_switches(config)
    lines: list[Finding] = []
    unconfirmed = "Whether Codex takes this switch from a profile is not confirmed, so doctor counts it as one that"
    for name in off[:MAX_SHOWN_DIFFERENCES]:
        shown = printable(name, limit=60)
        if name == selected:
            lines.append(("fail", f"Codex's {CONFIG_FILE} selects the profile {shown} (profile = ...), and "
                                  f"[profiles.{shown}.features] has hooks = false (or its older name, codex_hooks). "
                                  f"{unconfirmed} switches every hook off, agent-sentinel's included. Remove the "
                                  "line"))
        else:
            lines.append(("warn", f"[profiles.{shown}.features] in Codex's {CONFIG_FILE} has hooks = false (or its "
                                  f"older name, codex_hooks). {unconfirmed} may switch the hooks off whenever Codex "
                                  f"is started with that profile (--profile {shown})"))
    for name in unsure[:MAX_SHOWN_DIFFERENCES]:
        what = (f"[profiles.{printable(name, limit=60)}.features]" if name else "\"profile\" or \"profiles\"")
        lines.append(("fail" if name in ("", selected) else "warn",
                      f"{what} in Codex's {CONFIG_FILE} is not what doctor can read, so it cannot tell whether a "
                      "profile switches hooks off"))
    return lines


def _file_lines(what: str, path: str, layer: str, entries: list[Any], config: dict[str, Any] | None,
                platform: str | None = None) -> list[Finding]:
    """One hooks.json that holds agent-sentinel's entries: where, in which state, and what is wrong with each."""
    shown = printable(path, limit=300)
    events = ", ".join(dict.fromkeys(printable(entry[0], limit=40) for entry in entries))
    lines: list[Finding] = [("info", f"agent-sentinel's hooks are in {what} {HOOKS_FILE} ({shown}): {events}")]
    if layer == "system":
        lines.append(("ok", "the system's hooks are managed: Codex runs them without the approval in /hooks, and a "
                            "user cannot switch them off there"))
    else:
        states: dict[str, list[str]] = {}
        for event, group, handler, _, _ in entries:
            states.setdefault(trust_state(config, path, event, group, handler), []).append(
                printable(event, limit=40))
        for state, names in states.items():
            listed = ", ".join(dict.fromkeys(names))
            if state == NOT_TRUSTED:
                lines.append(("fail", f"installed but not trusted ({listed}): Codex's {CONFIG_FILE} has no approval "
                                      "for it, and Codex skips a hook that is not approved without a word. Open "
                                      "Codex and approve it with /hooks"))
            elif state == SWITCHED_OFF:
                lines.append(("fail", f"switched off ({listed}): Codex's {CONFIG_FILE} has enabled = false for it. "
                                      "Switch it on again in /hooks"))
            elif state == CANNOT_TELL:
                lines.append(("fail", f"doctor cannot tell whether Codex trusts it ({listed}): the state in "
                                      f"Codex's {CONFIG_FILE} could not be read with certainty. /hooks in Codex "
                                      "says"))
            else:
                # A warning and not information: an entry that was changed after its approval looks the same
                # here, and Codex skips that one without a word.
                lines.append(("warn", f"an approval is on record for it ({listed}); doctor cannot tell whether it "
                                      "is for this entry. It proves an approval was given once, at this place in "
                                      "the file; doctor does not compute Codex's hash, and Codex skips an entry "
                                      "that was changed since. If /hooks shows it as changed, approve it again"))
        if layer == "project":
            lines.append(("info", "Codex reads a project's hooks only in a project it trusts, which doctor cannot "
                                  "see"))
    for event, _, _, group, handler in entries:
        for level, problem in entry_problems(event, group, handler, platform):
            lines.append((level, f"the {printable(event, limit=40)} entry in {shown}: {problem}. {AGAIN}"))
    return lines


def _version_lines(version: tuple[int, int, int] | None) -> list[Finding]:
    """What a Codex of this version does not do for the hooks; or, unknown, which versions they need."""
    needs = (f"\"{ON_FAILURE}\": \"{BLOCK}\" needs Codex {version_text(ON_FAILURE_SINCE)} or later: an older one "
             "lets a call run when the hook cannot start, crashes or times out")
    if version is None:
        return [("info", f"doctor does not start Codex, so it does not know its version: {needs}. To have it judged, "
                         "give what `codex --version` prints with --codex-version")]
    this = f"Codex {version_text(version)}"
    if version < HOOKS_SINCE:
        return [("fail", f"{this} is older than {version_text(HOOKS_SINCE)}, the first with hooks switched on by "
                         "default: agent-sentinel's hooks may not run at all. Update Codex")]
    lines: list[Finding] = []
    if version < ON_FAILURE_SINCE:
        lines.append(("warn", f"{this} is older than {version_text(ON_FAILURE_SINCE)}, which brought "
                              f"\"{ON_FAILURE}\": \"{BLOCK}\": a hook that cannot start, crashes or times out lets "
                              "the call run, and whether that version takes a hooks file with the field in it was "
                              "not checked. Update Codex"))
    else:
        lines.append(("ok", f"{this} has \"{ON_FAILURE}\": \"{BLOCK}\" in its source: a hook that cannot start, "
                            "crashes or times out blocks the call. The field is not in Codex's documentation and "
                            "may change"))
    if version < TRUST_SINCE:
        lines.append(("info", f"{this} is older than {version_text(TRUST_SINCE)}, which brought the approval of "
                              "hooks: it keeps no approval, so what doctor says of one does not apply"))
    return lines


INSTALLATION = hosts.Installation(host=HOST, install=install, uninstall=uninstall, is_ours=is_ours,
                                  doctor=doctor_lines, files=hook_files)
