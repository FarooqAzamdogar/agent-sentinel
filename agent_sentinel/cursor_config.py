"""Cursor's side of `hook install`, `hook uninstall` and `doctor` (EXPERIMENTAL): its hooks files, and what they say.

Written from the vendor's hooks reference for Cursor's Agents Window, its
pages on third-party hooks, the Terminal UI and minimum versions, as they were
read on 2026-12-03 and 2026-12-04. It has NOT been run against Cursor, and
nothing here starts `cursor`, `cursor-agent` or `grok`.

The files (user_file, project_file, enterprise_file)
----------------------------------------------------
    ~/.cursor/hooks.json            one user's hooks. No variable moves ~/.cursor
    <project>/.cursor/hooks.json    a project's hooks, which run without a trust step. The agent can edit
                                    the file unless the enterprise ".cursor directory protection" is on
    /etc/cursor/hooks.json          the enterprise hooks (macOS: /Library/Application Support/Cursor;
                                    Windows: %ProgramData%\\Cursor), written by an administrator
    ~/.cursor/managed/team_<id>/hooks/   a team's hooks from the vendor's dashboard, which cannot set
                                    "failClosed"

Every source's hooks run, and a deny from any of them wins.

What `hook install cursor` writes (hook_entries, hook_entry)
------------------------------------------------------------
{"version": 1, "hooks": {EVENT: [ENTRY]}} with one entry each for
sessionStart, preToolUse, postToolUse, beforeShellExecution,
beforeMCPExecution and beforeReadFile, no matcher, and

    {"command": LINE, "timeout": SECONDS, "failClosed": true}

`"failClosed": true` makes a hook that crashes, runs past its timeout, exits
with another code or prints nothing block the action; without it each of
those lets the call run. The command is one line: on Windows, where the
desktop app runs a hook's command through PowerShell (which one is not
recorded), `& 'python' 'word' ...; exit $LASTEXITCODE`, which Windows
PowerShell 5.1 and PowerShell 7 read alike and which hands on the hook's own
exit code (2 denies); elsewhere the words quoted for a POSIX shell. The file
is ~/.cursor/hooks.json by default; --settings names another, such as a
project's .cursor/hooks.json, and --managed --out FILE writes the enterprise
form for an administrator to put in place.

The timeout (HOOK_TIMEOUT_SECONDS, RESULT_TIMEOUT_SECONDS)
---------------------------------------------------------
Cursor's own default is "platform default", which no page gives as a
number; the Terminal UI's is 5 seconds for PreToolUse. Measured the way
benchmarks/hook_speed.py measures the Claude Code hook (a new process per
call, the cursor template), on Windows with Python 3.13 on 2026-12-04, one
call took 0.27 to 0.35 seconds at the median and 0.43 at most. 4 seconds is
written for every event but postToolUse: ten times the slowest call measured,
and under the Terminal UI's 5. postToolUse scans the result, which takes
longer as the result grows (a 1 MiB result took 1.2 seconds), so it gets 30.
With "failClosed" a hook past its timeout blocks: a timeout that is too short
refuses calls, it lets none through.

What `doctor` reads (doctor_lines)
----------------------------------
The three hooks.json files for agent-sentinel's entries, whether each has
"failClosed": true and a timeout, which events are covered, and whether the
only installation is a project's. A file that cannot be read with certainty
is "cannot tell", which counts against the installation.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import cursor_hooks, hosts
from .cli_common import EXIT_ERROR, EXIT_OK, CommandError, full_path, load_policy, shown_path
from .textutil import printable

HOST = cursor_hooks.HOST
Finding = tuple[str, str]  # ("ok" | "info" | "warn" | "fail", what doctor says)

FOLDER = ".cursor"
HOOKS_FILE = "hooks.json"
TEAM_FOLDER = "managed"
# The enterprise hooks file, by system.
ENTERPRISE_FILES = {"linux": "/etc/cursor/hooks.json", "darwin": "/Library/Application Support/Cursor/hooks.json"}
WINDOWS_ENTERPRISE_FOLDER = "Cursor"
WINDOWS_PROGRAM_DATA = "ProgramData"
MAX_PATH_CHARS = 4096

# What `hook install cursor` writes.
FORMAT_VERSION = 1
HOOK_TIMEOUT_SECONDS = 4  # the module docstring says why
RESULT_TIMEOUT_SECONDS = 30
FAIL_CLOSED = "failClosed"
INSTALLED_EVENTS = (cursor_hooks.SESSION_START, cursor_hooks.PRE_TOOL_USE, cursor_hooks.POST_TOOL_USE,
                    cursor_hooks.BEFORE_SHELL, cursor_hooks.BEFORE_MCP, cursor_hooks.BEFORE_READ)
# What follows the call on Windows, so that PowerShell ends with the hook's own exit code.
POWERSHELL_EXIT = "; exit $LASTEXITCODE"
MAX_COMMAND_CHARS = 16 * 1024
WRITTEN_OPTIONS = ("--policy", "--audit", "--state-dir", "--audit-key-file", "--audit-max-bytes")
WRITTEN_SWITCHES = ("--no-log-args", "--audit-required", "--monitor")
MAX_SHOWN_DIFFERENCES = 5
AGAIN = "Install the hooks again: agent-sentinel hook install cursor"

# The versions the documents give (none was run). Hooks came in 1.7 (2025-09-29), preToolUse in 2.4
# (2026-01-22). The vendor's minimum-version page ("Current schedule as of October 26, 2026"): 3.12 from
# 2026-11-22, 3.18 from 2026-12-14; an older build's agent requests fail with "Update Required".
HOOKS_SINCE = "1.7 (2025-09-29)"
PRE_TOOL_USE_SINCE = "2.4 (2026-01-22)"
VENDOR_FLOOR = "3.12 from 2026-11-22 and 3.18 from 2026-12-14 (the vendor's schedule as of October 26, 2026)"
WRITTEN_FROM = "the vendor's pages as read on 2026-12-03 and 2026-12-04"
# The Terminal UI's switches for the Cursor hooks it reads.
GROK_SWITCH = "GROK_CURSOR_HOOKS_ENABLED"
GROK_TOML_SWITCH = "[compat.cursor] hooks = false"

EXPERIMENTAL = ("EXPERIMENTAL: written from the documentation (" + WRITTEN_FROM + ") and never run against "
                "Cursor")


# ---- where the files are ---------------------------------------------------------------------------

def cursor_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    """~/.cursor of this account; None when the environment names no user folder."""
    from . import home

    user = home.user_folder(environ, platform)
    return None if user is None else user / FOLDER


def user_file(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    folder = cursor_folder(environ, platform)
    return None if folder is None else folder / HOOKS_FILE


def enterprise_file(environ: Mapping[str, str] | None = None, platform: str | None = None) -> str | None:
    """The enterprise hooks file on this system; None when it cannot be told (Windows without %ProgramData%)."""
    platform = platform or sys.platform
    if platform != "win32":
        return ENTERPRISE_FILES["darwin" if platform == "darwin" else "linux"]
    data = (os.environ if environ is None else environ).get(WINDOWS_PROGRAM_DATA, "")
    if not data or "\x00" in data or len(data) > MAX_PATH_CHARS:
        return None
    return "\\".join((data.rstrip("\\/"), WINDOWS_ENTERPRISE_FOLDER, HOOKS_FILE))


def is_system_location(path: str) -> bool:
    """Whether a path, by its text, is an enterprise hooks file of Cursor's, on any system."""
    text = path.replace("\\", "/").lower().rstrip("/")
    return bool(re.search(r"(^|/)etc/cursor(/|$)", text) or re.search(r"/programdata/cursor(/|$)", text)
                or re.search(r"/application support/cursor(/|$)", text))


def cursor_present(environ: Mapping[str, str] | None = None, cwd: str | Path | None = None,
                   platform: str | None = None) -> bool:
    """Whether Cursor has been used by this account or is set up in this folder: a .cursor folder in either."""
    folders = [Path(cwd if cwd is not None else os.getcwd()) / FOLDER]
    user = cursor_folder(environ, platform)
    if user is not None:
        folders.append(user)
    return any(folder.is_dir() for folder in folders)


def hook_files() -> list[str]:
    """The hooks files of this account and this folder, for the texts that name them."""
    user = user_file()
    return [str(user) if user is not None else f"~/{FOLDER}/{HOOKS_FILE}", f"{FOLDER}/{HOOKS_FILE}"]


# ---- the hook entry --------------------------------------------------------------------------------

def command_line(words: list[str], platform: str | None = None) -> str:
    """A command's words as the one line of an entry's "command", for the shell Cursor runs it with here."""
    from .copilot_config import posix_line, powershell_line

    if (platform or sys.platform) == "win32":
        return powershell_line(words) + POWERSHELL_EXIT
    return posix_line(words)


def line_words(line: str, platform: str | None = None) -> list[str] | None:
    """The words of a command line when the WHOLE line is what command_line writes for them; None otherwise."""
    from .copilot_config import powershell_words
    from .launch import shell_words

    if len(line) > MAX_COMMAND_CHARS:
        return None
    if (platform or sys.platform) == "win32":
        if not line.endswith(POWERSHELL_EXIT):
            return None
        words = powershell_words(line[:-len(POWERSHELL_EXIT)])
    else:
        words = shell_words(line)
    try:
        return words if words and command_line(words, platform) == line else None
    except CommandError:
        return None


def hook_entry(event: str, words: list[str], platform: str | None = None) -> dict[str, Any]:
    """The entry for one event: the command line, the timeout, and "failClosed": true."""
    timeout = RESULT_TIMEOUT_SECONDS if event == cursor_hooks.POST_TOOL_USE else HOOK_TIMEOUT_SECONDS
    return {"command": command_line(words, platform), "timeout": timeout, FAIL_CLOSED: True}


def hook_entries(words: list[str], platform: str | None = None) -> dict[str, list[dict[str, Any]]]:
    """The "hooks" of a Cursor hooks file with only agent-sentinel's entries: every event, no matcher."""
    return {event: [hook_entry(event, words, platform)] for event in INSTALLED_EVENTS}


def is_ours(entry: Any) -> bool:
    """Whether a hook entry runs `agent-sentinel hook cursor`, read as a POSIX line or as PowerShell's."""
    from .copilot_config import powershell_words
    from .launch import shell_words

    if not isinstance(entry, dict) or not isinstance(entry.get("command"), str):
        return False
    line = entry["command"][:MAX_COMMAND_CHARS]
    bare = line[:-len(POWERSHELL_EXIT)] if line.endswith(POWERSHELL_EXIT) else line
    return any(hosts.runs_our_hook(words, HOST) for words in (shell_words(line), powershell_words(bare)) if words)


def entry_problems(event: str, entry: dict[str, Any], platform: str | None = None) -> list[Finding]:
    """What is wrong with one of agent-sentinel's entries, held against what `hook install cursor` writes."""
    if event not in cursor_hooks.EVENTS:
        return [("warn", f"it is written under {printable(event, limit=40)}, an event this hook does not answer: "
                         "every such event is refused")]
    problems: list[Finding] = []
    if entry.get("type", "command") != "command":
        problems.append(("fail", "its \"type\" is not \"command\", so Cursor does not run it as a command"))
    words = line_words(entry["command"], platform)
    if words is None or not hosts.runs_our_hook(words, HOST):
        problems.append(("fail", "its \"command\" is not the line `hook install cursor` writes on this system (more "
                                 "than the hook's command is on it, or it is written for another shell): the hook "
                                 "may not run, or its answer may be lost"))
    else:
        problems += [("warn", problem) for problem in _words_problems(words, platform)]
    if entry.get(FAIL_CLOSED) is not True:
        problems.append(("fail", f"it has no \"{FAIL_CLOSED}\": true, so a hook that crashes, runs past its timeout "
                                 "or prints nothing lets the call run"))
    timeout = entry.get("timeout")
    written = RESULT_TIMEOUT_SECONDS if event == cursor_hooks.POST_TOOL_USE else HOOK_TIMEOUT_SECONDS
    if timeout is None:
        problems.append(("warn", "it has no \"timeout\", so Cursor waits a \"platform default\" that its documents "
                                 f"do not give. `hook install cursor` writes {written}"))
    elif isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        problems.append(("warn", "its \"timeout\" is no number, so doctor cannot tell how long Cursor waits"))
    elif timeout <= 0:
        problems.append(("fail", f"its \"timeout\" is {timeout:g}, which leaves the hook no time to answer"))
    elif timeout != written:
        problems.append(("warn", f"its \"timeout\" is {timeout:g} where `hook install cursor` writes {written}"))
    matcher = entry.get("matcher")
    if matcher not in (None, "", "*"):
        said = printable(matcher, limit=80) if isinstance(matcher, str) else "a value that is no text"
        problems.append(("fail", f"its matcher is {said}: what it leaves out is not checked. `hook install cursor` "
                                 "writes no matcher"))
    unknown = [key for key in entry if key not in ("command", "timeout", FAIL_CLOSED, "matcher", "type")]
    for key in unknown[:MAX_SHOWN_DIFFERENCES]:
        problems.append(("warn", f"it has \"{printable(key, limit=40)}\", a field `hook install cursor` does not "
                                 "write, which may decide whether or how Cursor runs the entry"))
    return problems


def _words_problems(words: list[str], platform: str | None) -> list[str]:
    """What the words of a line that runs the hook hold that hosts.hook_words does not write."""
    from . import home
    from .wrapping import ISOLATED_MODULE, PLAIN_MODULE, command_start

    problems = []
    start = command_start(words) or 0
    if words[1:start] not in (ISOLATED_MODULE, PLAIN_MODULE):
        problems.append("starts agent-sentinel another way than `hook install cursor` writes (the full path of a "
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
        problems.append("has words `hook install cursor` does not write "
                        f"({', '.join(unknown[:MAX_SHOWN_DIFFERENCES])})")
    return problems


# ---- hook install cursor, hook uninstall cursor ----------------------------------------------------

def install(args: Any) -> int:
    """`agent-sentinel hook install cursor`: show (and with --apply make) the change to a hooks file, by default
    ~/.cursor/hooks.json; with --managed --out FILE, write the enterprise form as a new file."""
    from . import audit_chain, cli_hook, home

    if args.scan_subagent_reports:
        raise CommandError("--scan-subagent-reports is for Claude Code; Cursor's hooks see a subagent's own tool "
                           "calls, and every tool's result is scanned")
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
    hooks = hook_entries(words)
    _print_header(policy_path, policy, audit, state, args)
    if managed_file is not None:
        return _write_managed(managed_file, hooks)
    files = {"policy": policy_path, "audit log": audit, "state folder": state}
    if key_file is not None:
        files["audit key file"] = key_file
    target = _target(args.settings)
    _change_file(target, hooks, args.apply, files, own=args.settings is None)
    from .copilot_config import _warn_about_python

    _warn_about_python(words[0], python)
    return EXIT_OK


def uninstall(args: Any) -> int:
    """`agent-sentinel hook uninstall cursor --settings FILE`: take agent-sentinel's entries out of a hooks file."""
    return _change_file(Path(full_path(args.settings)), {}, args.apply, {})


def _target(settings: str | None) -> Path:
    if settings is not None:
        return Path(full_path(settings))
    user = user_file()
    if user is None:
        raise CommandError("no user folder is known, so agent-sentinel cannot tell where ~/.cursor is; name the file "
                           "with --settings FILE")
    return user


def _managed_target(args: Any) -> Path | None:
    """The file `--managed --out FILE` writes, or None without --managed. Never a place Cursor reads from."""
    if not args.managed:
        if args.out is not None:
            raise CommandError("--out is the file of --managed; without --managed the hooks go into a hooks file "
                               "(--settings FILE)")
        return None
    if not args.out:
        raise CommandError("--managed needs --out FILE: agent-sentinel writes the hooks to a file you name, never "
                           "to the enterprise path Cursor reads them from")
    if args.settings is not None or args.apply:
        raise CommandError("--managed writes a new file (--out FILE); it takes neither --settings nor --apply")
    path = full_path(args.out)
    for spelling in (args.out, path, os.path.realpath(path)):
        if is_system_location(spelling):
            raise CommandError(f"--out {printable(path, limit=300)} is where Cursor reads an administrator's hooks "
                               "from. agent-sentinel does not write there: give --out a file elsewhere, and have an "
                               "administrator put it in place")
    return Path(path)


def _file_text(hooks: dict[str, Any]) -> str:
    return json.dumps({"version": FORMAT_VERSION, "hooks": hooks}, indent=2) + "\n"


def _write_managed(path: Path, hooks: dict[str, Any]) -> int:
    """Write the hooks as a new hooks file, and say where an administrator must put it."""
    if not path.parent.is_dir():
        raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another --out")
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as handle:  # "x": never over a file that exists
            handle.write(_file_text(hooks))
    except FileExistsError:
        raise CommandError(f"{path} already exists, and agent-sentinel does not overwrite a file; give another "
                           "--out, or move that file away first") from None
    except OSError as exc:
        raise CommandError(f"cannot write {path}: {exc.strerror or exc}") from exc
    print(f"\nWrote {shown_path(path)}: the hooks as a Cursor hooks file. It does nothing where it is.")
    print("\nAn administrator must put it where Cursor reads the enterprise hooks from (merging it with any hooks "
          "already there):")
    print(f"  Windows  C:\\{WINDOWS_PROGRAM_DATA}\\{WINDOWS_ENTERPRISE_FOLDER}\\{HOOKS_FILE}")
    print(f"  macOS    {ENTERPRISE_FILES['darwin']}")
    print(f"  Linux    {ENTERPRISE_FILES['linux']}")
    print("\nWhy: neither a user's nor a project's file can lift its deny, and the agent cannot edit it. What it "
          "does not do: the hooks name this account's policy, audit log and state folder, and this Python, so "
          "another user's Cursor runs the same entries and every call of theirs is refused unless their account "
          "can use those files. Hooks set in the vendor's team dashboard cannot carry \"failClosed\".")
    print("\nNext: once the file is in place, take agent-sentinel's entries out of your own hooks file "
          "(agent-sentinel hook uninstall cursor --settings FILE --apply; with both, each call is checked twice), "
          "restart Cursor, and run agent-sentinel doctor.")
    return EXIT_OK


def _print_header(policy_path: str, policy: Any, audit: str, state: str, args: Any) -> None:
    print("Cursor hooks: agent-sentinel checks every tool call of Cursor's Agents Window before it runs (preToolUse, "
          "beforeShellExecution, beforeMCPExecution, beforeReadFile), and what every tool returns.")
    print(f"              {EXPERIMENTAL}.")
    warnings = policy.warnings()
    note = f"; {len(warnings)} warning(s): agent-sentinel validate {shown_path(policy_path)}" if warnings else ""
    print(f"Policy:        {shown_path(policy_path)} (default {policy.default}, "
          f"{len(policy.tools)} tool rule(s){note})")
    print("               Tools have Cursor's own names: Shell, Read, Write, Grep, Delete, Task, WebFetch, WebSearch. "
          "An MCP tool is judged as mcp__<server>__<tool>; where Cursor does not name the server (preToolUse) by "
          "the strictest verdict any server's name could get.")
    if policy.tool_level_action(cursor_hooks.SHELL_TOOL) == "block":
        print("  Warning: the policy blocks Cursor's own tool Shell (it has no rule that allows it). "
              "`agent-sentinel init --template cursor` writes a policy with rules for Cursor's tools.")
    if policy.may_ask():
        print("  Note: the policy has rules that ask a person. Cursor shows its prompt only in beforeShellExecution "
              "and beforeMCPExecution, and every call also passes preToolUse, where an \"ask\" is refused: in "
              "practice such a call is refused.")
    if any(rule.sources is not None for rule in policy.tools):
        print("  Warning: the policy has rules with \"sources\". Cursor does not say where an MCP server was "
              "configured, so those rules refuse every call.")
    print(f"Audit log:     {shown_path(audit)} (its records carry \"server\": \"{HOST.name}\")")
    print(f"Session state: {shown_path(state)} (keep it out of the agent's reach)")
    print(f"Failing:       every entry has \"{FAIL_CLOSED}\": true and a timeout ({HOOK_TIMEOUT_SECONDS} seconds; "
          f"postToolUse {RESULT_TIMEOUT_SECONDS}): a hook that crashes, runs past it or prints nothing blocks. "
          f"Without \"{FAIL_CLOSED}\" each of those lets the call run.")
    print(f"Versions:      hooks since Cursor {HOOKS_SINCE}, preToolUse since {PRE_TOOL_USE_SINCE}; the vendor allows "
          f"only {VENDOR_FLOOR}.")
    if args.scan_all_results:
        print("--scan-all-results changes nothing here: for Cursor every tool's result is scanned always.")


def merged_hooks(existing: Any, ours: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """A hooks file's "hooks" with agent-sentinel's entries replaced by `ours`; every other entry kept as it is."""
    if existing is None:
        existing = {}
    if not isinstance(existing, dict):
        raise CommandError('"hooks" in the file is not an object ({ ... }); fix it by hand first')
    merged: dict[str, Any] = {}
    for event, entries in existing.items():
        if not isinstance(entries, list):
            raise CommandError(f'"hooks.{printable(event, limit=40)}" in the file is not a list; fix it by hand first')
        kept = [entry for entry in entries if not is_ours(entry)]
        if entries and not kept and event not in ours:
            continue  # only agent-sentinel's entries were under this event
        merged[event] = kept
    for event, entries in ours.items():
        merged[event] = [*merged.get(event, []), *entries]
    return merged


def _change_file(path: Path, hooks: dict[str, list[dict[str, Any]]], apply: bool, files: dict[str, str],
                 own: bool = False) -> int:
    """Show, and with `apply` make, the change that leaves `hooks` as agent-sentinel's only entries in a hooks file.

    With no hooks, that takes them out (uninstall). Every other entry, and
    every other byte of the file, is kept (config_file.py). A file that is
    not strict JSON, whose "version" is not 1 or whose "hooks" is not an
    object of lists is refused and left as it is. own: the user's file, whose
    folder (~/.cursor) must exist: Cursor makes it.
    """
    import difflib

    from . import cli_hook
    from .config_file import create_config, read_config, with_top_level_value, write_config
    from .leaks import redact_value

    removing = not hooks
    if is_system_location(str(path)) or is_system_location(os.path.realpath(path)):
        raise CommandError(f"{path} is where Cursor reads an administrator's hooks from, which agent-sentinel does "
                           "not write to; see hook install cursor --managed")
    config = None
    if path.exists() or path.is_symlink():
        config = read_config(path, for_writing=True)
        version = config.document.get("version")
        if version != FORMAT_VERSION or isinstance(version, bool):
            raise CommandError(f"{path} is not a Cursor hooks file (its \"version\" is not {FORMAT_VERSION}); fix it "
                               "by hand first")
        old = config.document.get("hooks")
    elif removing:
        raise CommandError(f"there is no file at {path}")
    elif not path.parent.is_dir():
        raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another file with "
                           "--settings" + (". (Has Cursor been used by this account?)" if own else ""))
    else:
        old = None
    new = merged_hooks(old, hooks)
    print(f"\nHooks file: {shown_path(path)}" + ("" if config is not None else " (does not exist yet; it would be "
                                                                           "created)"))
    _warn_about_project(path, files)
    if new == (old if old is not None else {}) and config is not None:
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
        create_config(path, _file_text(new))
        print(f"\nCreated {shown_path(path)}.")
    else:
        backup = write_config(config, with_top_level_value(config, "hooks", new))
        print(f"\nBackup of the original: {shown_path(backup)}")
        print(f"Wrote {shown_path(path)}.")
    if removing:
        print("agent-sentinel's entries are out of the file; every other entry is as it was."
              + ("" if new else " It holds no hook now, and may be deleted."))
    else:
        print("Next: Cursor reloads the file when it changes; check the Hooks tab and the Hooks output channel, run "
              "agent-sentinel doctor, and try a call the policy blocks.")
        print(f"To undo: agent-sentinel hook uninstall cursor --settings {shown_path(path)} --apply")
    return EXIT_OK


def _warn_about_project(hooks_file: Path, files: dict[str, str]) -> None:
    """For a project's hooks file (<project>/.cursor/hooks.json): what holds there and not for a user's."""
    if not files or hooks_file.parent.name.lower() != FOLDER or _is_user_file(hooks_file):
        return
    from .clients import inside_folder

    project = hooks_file.parent.parent
    print("Note: this is a project's hooks file. The agent can edit it, and so take the hooks out, unless the "
          "enterprise \".cursor directory protection\" is on (team dashboard, Enterprise only); it runs only in this "
          "project, and whoever can change the project can change it.")
    exposed = [what for what, path in files.items() if inside_folder(path, project)]
    if exposed:
        print(f"Warning: the {', the '.join(exposed)} would be inside the project folder, where the agent's own tools "
              "may be able to change them (and so switch the protection off). Keep them in the agent-sentinel home "
              "folder.")


def _is_user_file(path: Path) -> bool:
    user = user_file()
    return user is not None and os.path.normcase(os.path.abspath(path)) == os.path.normcase(os.path.abspath(user))


# ---- what the files say ----------------------------------------------------------------------------

def our_entries(document: Any) -> tuple[list[tuple[str, dict[str, Any]]], bool]:
    """agent-sentinel's entries in a hooks document, (event, entry), and whether it has more than are looked at."""
    from .control_plane import MAX_HOOK_ENTRIES

    hooks = document.get("hooks") if isinstance(document, dict) else None
    if not isinstance(hooks, dict):
        return [], False
    found: list[tuple[str, dict[str, Any]]] = []
    seen = 0
    for event, entries in hooks.items():
        for entry in entries if isinstance(entries, list) else []:
            seen += 1
            if seen > MAX_HOOK_ENTRIES:
                return found, True
            if is_ours(entry):
                found.append((event, entry))
    return found, False


def _read(path: str | Path) -> tuple[dict[str, Any] | None, str | None]:
    """A file's JSON object; (None, None) when it is not there, (None, why) when it cannot be read with certainty."""
    from .config_file import ConfigError, read_config

    if not os.path.lexists(path):
        return None, None
    try:
        return read_config(Path(path)).document, None
    except ConfigError as exc:
        return None, printable(str(exc).splitlines()[0], limit=200)


def doctor_lines(version: tuple[int, int, int] | None = None, environ: Mapping[str, str] | None = None,
                 cwd: str | Path | None = None, platform: str | None = None,
                 system: str | None = None) -> list[Finding]:
    """What doctor says about agent-sentinel's Cursor hooks; nothing where Cursor has not been used. Read-only.

    `system` stands in for the enterprise hooks file in tests (enterprise_file
    otherwise). Cursor is never started, and its version is not asked for: no
    page says how a shell reads it.
    """
    environ = os.environ if environ is None else environ
    if not cursor_present(environ, cwd, platform):
        return []
    project = Path(cwd if cwd is not None else os.getcwd())
    user = user_file(environ, platform)
    system = enterprise_file(environ, platform) if system is None else system
    places = [(what, path) for what, path in (
        ("the enterprise", system), ("your own", str(user) if user is not None else None),
        ("this project's", str(project / FOLDER / HOOKS_FILE))) if path is not None]
    lines: list[Finding] = []
    found: list[tuple[str, str, list[tuple[str, dict[str, Any]]]]] = []
    unread = False
    for what, path in places:
        document, why = _read(path)
        shown = printable(path, limit=300)
        if why is not None:
            unread = True
            lines.append(("warn", f"{shown} cannot be read with certainty ({why}), so doctor cannot tell whether "
                                  "hooks are in it, and Cursor may not load it either"))
            continue
        if document is None:
            continue
        entries, more = our_entries(document)
        if more:
            lines.append(("warn", f"{shown} has more hook entries than doctor reads, so the rest were not looked at"))
        if entries:
            if document.get("version") != FORMAT_VERSION or isinstance(document.get("version"), bool):
                lines.append(("fail", f"{shown} has agent-sentinel's hooks, and its \"version\" is not "
                                      f"{FORMAT_VERSION}: Cursor may not read the file. {AGAIN}"))
            found.append((what, path, entries))
    if not found:
        lines.append(("warn" if unread else "info",
                      "no agent-sentinel hook was found in Cursor's hooks files (the enterprise file, "
                      f"~/{FOLDER}/{HOOKS_FILE}, {FOLDER}/{HOOKS_FILE} here). To check tool calls inside Cursor "
                      "(experimental): agent-sentinel hook install cursor --policy POLICY"))
        return lines
    covered: set[str] = set()
    for what, path, entries in found:
        shown = printable(path, limit=300)
        events = ", ".join(dict.fromkeys(printable(event, limit=40) for event, _ in entries))
        lines.append(("info", f"agent-sentinel's hooks are in {what} file {shown}: {events}"))
        for event, entry in entries:
            problems = entry_problems(event, entry, platform)
            if not any(level == "fail" for level, _ in problems):
                covered.add(event)
            lines += [(level, f"the {printable(event, limit=40)} entry in {shown}: {problem}. {AGAIN}")
                      for level, problem in problems]
        if what == "the enterprise":
            lines.append(("ok", "enterprise hooks: an administrator's file, which no user's or project's file can "
                                "lift a deny of"))
    layers = {what for what, _, _ in found}
    if layers == {"this project's"}:
        lines.append(("warn", "agent-sentinel's Cursor hooks are only in this project's .cursor/hooks.json: they "
                              "protect this project alone, and the agent can edit the file (and so take them out) "
                              "unless the enterprise \".cursor directory protection\" is on. Install them in "
                              f"~/{FOLDER}/{HOOKS_FILE} as well: agent-sentinel hook install cursor"))
    for event in INSTALLED_EVENTS:
        if event in covered:
            continue
        if event in cursor_hooks.PERMISSION_EVENTS:
            lines.append(("fail", f"no entry of agent-sentinel's that runs as installed is under {event}, so the calls "
                                  f"it carries are not checked there. {AGAIN}"))
        elif event == cursor_hooks.POST_TOOL_USE:
            lines.append(("warn", f"no working entry under {event}: what tools return is not scanned. {AGAIN}"))
        else:
            lines.append(("warn", f"no working entry under {event}: a session's state is never begun, so its flow "
                                  f"rules count it as having read everything. {AGAIN}"))
    lines += _always_lines(environ, user)
    lines += _claude_code_lines(project, user)
    return lines


def _always_lines(environ: Mapping[str, str], user: Path | None) -> list[Finding]:
    """The lines of their own that hold wherever the hooks are installed."""
    grok = environ.get(GROK_SWITCH)
    said = "" if grok is None else f" ({GROK_SWITCH} is {printable(grok, limit=20)} here)"
    lines: list[Finding] = [
        ("info", f"a hook that crashes or runs past its timeout lets the call run on Cursor unless its entry has "
                 f"\"{FAIL_CLOSED}\": true, which `hook install cursor` writes on every entry"),
        ("info", f"hooks set in the vendor's team dashboard cannot set \"{FAIL_CLOSED}\": a team's hooks fail open, "
                 "so do not distribute agent-sentinel's that way"),
        ("warn", "the grok Terminal UI reads the same .cursor/hooks.json under looser rules (a malformed answer is "
                 f"let through), and {GROK_SWITCH}=0 or {GROK_TOML_SWITCH} switch its Cursor hooks off{said}. This "
                 "hook refuses every call the Terminal UI sends, so it does not protect grok sessions reliably"),
        ("info", f"{EXPERIMENTAL}. Hooks came in Cursor {HOOKS_SINCE}, preToolUse in {PRE_TOOL_USE_SINCE}; the vendor "
                 f"allows only {VENDOR_FLOOR}. doctor does not ask Cursor its version. Until an administrator turns "
                 "on \"Block until hooks are ready\", the first prompt after Cursor starts may run before the hooks "
                 "are loaded"),
    ]
    team = None if user is None else user.parent / TEAM_FOLDER
    if team is not None and team.is_dir():
        lines.append(("info", f"{printable(str(team), limit=300)} holds team hooks from the dashboard, which run "
                              f"without \"{FAIL_CLOSED}\""))
    return lines


def _claude_code_lines(project: Path, user: Path | None) -> list[Finding]:
    """Cursor runs Claude Code's hooks too, and agent-sentinel's refuse its calls there."""
    from .copilot_config import _holds_claude_code_hooks

    files = [project / ".claude" / name for name in ("settings.json", "settings.local.json")]
    if user is not None:
        files.append(user.parent.parent / ".claude" / "settings.json")
    lines: list[Finding] = []
    for path in files:
        document, _ = _read(path)
        if document is not None and _holds_claude_code_hooks(document):
            lines.append(("warn", f"{printable(str(path), limit=300)} holds agent-sentinel's Claude Code hooks, and "
                                  "Cursor runs them too (third-party hooks, on by default). `hook claude-code` "
                                  "refuses Cursor's calls, so they are denied: turn off \"Include Third-Party "
                                  "Plugins, Skills, and Other Configs\" in Cursor, or rely on `hook cursor` alone"))
    return lines


INSTALLATION = hosts.Installation(host=HOST, install=install, uninstall=uninstall, is_ours=is_ours,
                                  doctor=doctor_lines, files=hook_files)
