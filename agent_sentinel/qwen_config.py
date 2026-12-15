"""Qwen Code's side of `hook install`, `hook uninstall` and `doctor` (EXPERIMENTAL): its settings files, and what
they say about hooks.

Written from Qwen Code's hooks and settings pages and its hook runner at commit dc0f330 of QwenLM/qwen-code (see
qwen_hooks.py), read on 2026-12-07. It has NOT been run against Qwen Code, and nothing here starts `qwen`.

The files (user_file)
---------------------
    ~/.qwen/settings.json           one user's settings, with its "hooks"
    <project>/.qwen/settings.json   a project's. Its hooks run only after the user approves that exact
                                    configuration, and never in a run that cannot ask (-p, --acp)
    /etc/qwen-code/settings.json    the system's (Windows: C:\\ProgramData\\qwen-code; macOS: /Library/Application
                                    Support/QwenCode), and system-defaults.json beside it. agent-sentinel never
                                    writes there

The hooks of every file run (each event's list is joined), and identical entries run once.

What `hook install qwen` writes (hook_groups, handler)
-------------------------------------------------------
Under "hooks": PreToolUse and PostToolUse with the matcher "*" (every tool), and SessionStart with none, each
with one handler in exec form, which starts the program with its arguments and no shell:

    {"type": "command", "command": PYTHON, "args": [...], "timeout": 30, "onFailure": "block"}

"onFailure": "block" makes a hook that times out, cannot be started, or fails another way deny the call; Qwen
Code reads it from v0.29.4 on. SessionStart's entry has none: Qwen Code does not block on that event. The
timeout is in seconds (a value of 1000 or more would be read as milliseconds) and stays under the 60 seconds
Qwen Code waits for a batch of PreToolUse hooks. The handler has no "name", so it cannot be switched off by
name while Qwen Code runs. On Windows exec form starts only a real program (.exe), so a Python started through
a .cmd or .bat file is refused. Every other key of the file, and every other hook, is kept as it is.

What `doctor` reads (doctor_lines)
----------------------------------
The user's and this project's settings.json: agent-sentinel's entries and how they differ from what install
writes, which events are covered, and "disableAllHooks", which switches every hook off; a project's value
outranks the user's. A file that cannot be read with certainty is "cannot tell". The system's settings files are
not read.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import hosts, qwen_hooks
from .cli_common import EXIT_ERROR, EXIT_OK, CommandError, full_path, load_policy, shown_path
from .textutil import printable

HOST = qwen_hooks.HOST
Finding = tuple[str, str]  # ("ok" | "info" | "warn" | "fail", what doctor says)

FOLDER = ".qwen"
SETTINGS_FILE = "settings.json"
MAX_SHOWN_DIFFERENCES = 5

# What `hook install qwen` writes.
HOOK_TIMEOUT_SECONDS = 30
# Qwen Code reads a timeout of this many or more as milliseconds (hook-timeout.ts), and waits at most this long
# for a batch of PreToolUse hooks (hooks.md).
MILLISECONDS_FROM = 1000
BATCH_DEADLINE_SECONDS = 60
DEFAULT_TIMEOUT_SECONDS = 60
TOOL_MATCHER = "*"
TOOL_EVENTS = (qwen_hooks.PRE_TOOL_USE, qwen_hooks.POST_TOOL_USE)
INSTALLED_EVENTS = (qwen_hooks.SESSION_START, *TOOL_EVENTS)
# Matchers that take in every tool (hooks.md: "", "*" or ".*"), or no matcher at all.
EVERY_TOOL = (None, "", "*", ".*")
ON_FAILURE = "onFailure"
BLOCK = "block"
DISABLE_ALL = "disableAllHooks"
# The switches of Qwen Code's own environment that turn every hook off (hooks.md).
SWITCH_VARIABLES = ("QWEN_CODE_SAFE_MODE", "QWEN_CODE_SIMPLE")
WRITTEN_OPTIONS = ("--policy", "--audit", "--state-dir", "--audit-key-file", "--audit-max-bytes")
WRITTEN_SWITCHES = ("--no-log-args", "--audit-required", "--monitor")
AGAIN = "Install the hooks again: agent-sentinel hook install qwen"

ON_FAILURE_SINCE = "v0.29.4"
WRITTEN_FROM = "Qwen Code's source at commit dc0f330, as read on 2026-12-07"
EXPERIMENTAL = "EXPERIMENTAL: written from " + WRITTEN_FROM + " and never run against Qwen Code"
NEEDS_VERSION = (f"needs Qwen Code {ON_FAILURE_SINCE} or later for \"{ON_FAILURE}\": \"{BLOCK}\"; an older one "
                 "lets a call run when its hook fails, times out or cannot be started. The entry's \"args\" and "
                 f"\"{ON_FAILURE}\" are read by Qwen Code's source, not named on its hooks page (last updated "
                 "2026-11-13): a build that ignored \"args\" would run a bare Python, which lets every call through. "
                 "After updating Qwen Code, check that a call the policy refuses is refused")
# Where Qwen Code keeps the user's approval of a project's hooks (its hooks page, read 2026-12-11).
APPROVALS_FILE = "hookApprovals.json"


# ---- where the files are ---------------------------------------------------------------------------

def qwen_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    """~/.qwen of this account; None when the environment names no user folder."""
    from . import home

    user = home.user_folder(environ, platform)
    return None if user is None else user / FOLDER


def user_file(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    folder = qwen_folder(environ, platform)
    return None if folder is None else folder / SETTINGS_FILE


def qwen_present(environ: Mapping[str, str] | None = None, cwd: str | Path | None = None,
                 platform: str | None = None) -> bool:
    """Whether Qwen Code has been used by this account or is set up in this folder: a .qwen folder in either."""
    folders = [Path(cwd if cwd is not None else os.getcwd()) / FOLDER]
    user = qwen_folder(environ, platform)
    if user is not None:
        folders.append(user)
    try:
        return any(folder.is_dir() for folder in folders)
    except OSError:
        return True  # there, and the system will not say what it is: look


def is_system_location(path: str) -> bool:
    """Whether a path, by its text, is in a folder Qwen Code reads the system's settings from, on any system."""
    text = path.replace("\\", "/").lower().rstrip("/")
    return bool(re.search(r"(^|/)etc/qwen-code(/|$)", text) or re.search(r"/programdata/qwen-code(/|$)", text)
                or re.search(r"/application support/qwencode(/|$)", text))


def hook_files() -> list[str]:
    """The settings files of this account and this folder, for the texts that name them."""
    user = user_file()
    return [str(user) if user is not None else f"~/{FOLDER}/{SETTINGS_FILE}", f"{FOLDER}/{SETTINGS_FILE}"]


# ---- the hook entry --------------------------------------------------------------------------------

def handler(words: list[str], event: str) -> dict[str, Any]:
    """The handler that runs `agent-sentinel hook qwen`, in exec form: the program, its arguments, the timeout."""
    entry: dict[str, Any] = {"type": "command", "command": words[0], "args": list(words[1:]),
                             "timeout": HOOK_TIMEOUT_SECONDS}
    if event in TOOL_EVENTS:
        entry[ON_FAILURE] = BLOCK
    return entry


def hook_groups(words: list[str]) -> dict[str, list[dict[str, Any]]]:
    """The "hooks" of a settings file with only agent-sentinel's entries: event -> matcher groups."""
    groups: dict[str, list[dict[str, Any]]] = {
        qwen_hooks.SESSION_START: [{"hooks": [handler(words, qwen_hooks.SESSION_START)]}]}
    for event in TOOL_EVENTS:
        groups[event] = [{"matcher": TOOL_MATCHER, "hooks": [handler(words, event)]}]
    return groups


def entry_words(entry: Any) -> list[str] | None:
    """The words a handler runs: exec form's program and arguments, or a shell line read as a POSIX shell and as
    PowerShell would (the first that runs the hook). None for anything else."""
    from .control_plane import MAX_HOOK_COMMAND_CHARS
    from .copilot_config import powershell_words
    from .launch import shell_words

    if not isinstance(entry, dict) or not isinstance(entry.get("command"), str):
        return None
    args = entry.get("args")
    if args is not None:
        if not isinstance(args, list) or not all(isinstance(word, str) for word in args):
            return None
        return [entry["command"], *args]
    line = entry["command"][:MAX_HOOK_COMMAND_CHARS]
    readings = [words for words in (shell_words(line), powershell_words(line)) if words]
    return next((words for words in readings if hosts.runs_our_hook(words, HOST)), readings[0] if readings else None)


def is_ours(entry: Any) -> bool:
    """Whether a handler runs `agent-sentinel hook qwen`, in exec form or as one shell line."""
    words = entry_words(entry)
    return words is not None and hosts.runs_our_hook(words, HOST)


def entry_problems(event: str, group: dict[str, Any], entry: dict[str, Any],
                   platform: str | None = None) -> list[Finding]:
    """What is wrong with one of agent-sentinel's handlers, held against what `hook install qwen` writes."""
    if event not in qwen_hooks.EVENTS:
        return [("warn", f"it is written under {printable(event, limit=40)}, an event this hook does not answer: "
                         "every such event is refused")]
    problems: list[Finding] = []
    if entry.get("type") != "command":
        problems.append(("fail", "its \"type\" is not \"command\", so Qwen Code does not run it as a command"))
    if not isinstance(entry.get("args"), list):
        problems.append(("warn", "it has no \"args\", so Qwen Code runs its command through a shell (cmd.exe on "
                                 "Windows) and not in exec form as `hook install qwen` writes it"))
    words = entry_words(entry)
    if words is not None:
        problems += [("warn", problem) for problem in _words_problems(words, platform)]
    if event in TOOL_EVENTS and entry.get(ON_FAILURE) != BLOCK:
        problems.append(("fail", f"it has no \"{ON_FAILURE}\": \"{BLOCK}\", so a hook that fails, times out or "
                                 "cannot be started lets the call run"))
    problems += _timeout_problems(entry.get("timeout"))
    matcher = group.get("matcher")
    if event in TOOL_EVENTS and matcher not in EVERY_TOOL:
        said = printable(matcher, limit=80) if isinstance(matcher, str) else "a value that is no text"
        problems.append(("fail", f"its matcher is {said}: the tools it leaves out are not checked. `hook install "
                                 f"qwen` writes \"{TOOL_MATCHER}\""))
    if event == qwen_hooks.SESSION_START and matcher not in EVERY_TOOL:
        problems.append(("warn", "its matcher leaves out some session starts, whose state is then never begun"))
    if "name" in entry:
        problems.append(("warn", "it has a \"name\", so it can be switched off by name while Qwen Code runs; `hook "
                                 "install qwen` writes none"))
    if entry.get("async") is True:
        problems.append(("fail", "it is \"async\", so Qwen Code does not wait for its answer"))
    return problems


def _timeout_problems(timeout: Any) -> list[Finding]:
    if timeout is None:
        return [("info", f"it has no \"timeout\", so Qwen Code waits its default of {DEFAULT_TIMEOUT_SECONDS} s")]
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        return [("warn", "its \"timeout\" is no positive number, so Qwen Code waits its default")]
    seconds = timeout / 1000 if timeout >= MILLISECONDS_FROM else timeout
    if seconds > BATCH_DEADLINE_SECONDS:
        return [("info", f"its \"timeout\" is {seconds:g} s, past the {BATCH_DEADLINE_SECONDS} s Qwen Code waits for "
                         "a batch of PreToolUse hooks, where it denies the call")]
    return []


def _words_problems(words: list[str], platform: str | None) -> list[str]:
    """What the words of an entry that runs the hook hold that hosts.hook_words does not write."""
    from . import home
    from .wrapping import ISOLATED_MODULE, PLAIN_MODULE, command_start

    problems = []
    start = command_start(words) or 0
    if words[1:start] not in (ISOLATED_MODULE, PLAIN_MODULE):
        problems.append("starts agent-sentinel another way than `hook install qwen` writes (the full path of a "
                        "Python, then -I -m agent_sentinel)")
    elif not home.is_absolute(words[0], platform):
        problems.append(f"starts {printable(words[0], limit=120)} by name and not by its full path, so whatever has "
                        "that name first on PATH would run")
    elif (platform or sys.platform) == "win32" and not words[0].lower().endswith(".exe"):
        problems.append(f"starts {printable(words[0], limit=120)}, which is no .exe: on Windows Qwen Code's exec "
                        "form starts only a real program")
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
        shown = ", ".join(unknown[:MAX_SHOWN_DIFFERENCES])
        problems.append(f"has words `hook install qwen` does not write ({shown})")
    return problems


# ---- hook install qwen, hook uninstall qwen --------------------------------------------------------

def install(args: Any) -> int:
    """`agent-sentinel hook install qwen`: show (and with --apply make) the change to a settings file, by default
    ~/.qwen/settings.json."""
    from . import audit_chain, cli_hook, home

    if args.scan_subagent_reports:
        raise CommandError("--scan-subagent-reports is for Claude Code; Qwen Code's hooks scan what every tool "
                           "returns")
    if args.managed or args.out is not None:
        raise CommandError("--managed and --out are for Claude Code and Cursor; for Qwen Code an administrator puts "
                           "the hooks into the system's settings.json by hand (see the README)")
    python = os.path.abspath(sys.executable)
    check_python(python)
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
    check = cli_hook.this_python()
    words = [python, *hosts.hook_words(
        HOST, check.isolated, policy_path, audit, state, log_args=not args.no_log_args,
        audit_options=cli_hook.audit_options(key_file, args.audit_required, args.audit_max_bytes,
                                             monitor=getattr(args, "monitor", False)))]
    _print_header(policy_path, policy, audit, state, args)
    files = {"policy": policy_path, "audit log": audit, "state folder": state}
    if key_file is not None:
        files["audit key file"] = key_file
    _change_file(_target(args.settings), hook_groups(words), args.apply, files, own=args.settings is None)
    _warn_about_python(python, check)
    return EXIT_OK


def check_python(python: str, platform: str | None = None) -> None:
    """Refuse a Python that exec form cannot start: on Windows anything but a real .exe (hooks.md)."""
    if (platform or sys.platform) == "win32" and not python.lower().endswith(".exe"):
        raise CommandError(f"{printable(python, limit=200)} is no .exe, and on Windows Qwen Code starts a hook's "
                           "program only when it is one (a .cmd or .bat file needs a shell). Run this command with "
                           "the python.exe that has agent-sentinel installed")


def uninstall(args: Any) -> int:
    """`agent-sentinel hook uninstall qwen --settings FILE`: take agent-sentinel's entries out of a settings file."""
    return _change_file(Path(full_path(args.settings)), {}, args.apply, {})


def _target(settings: str | None) -> Path:
    if settings is not None:
        return Path(full_path(settings))
    user = user_file()
    if user is None:
        raise CommandError("no user folder is known, so agent-sentinel cannot tell where ~/.qwen is; name the file "
                           "with --settings FILE")
    return user


def _print_header(policy_path: str, policy: Any, audit: str, state: str, args: Any) -> None:
    print("Qwen Code hooks: agent-sentinel checks every tool call before it runs (PreToolUse), and what every tool "
          "returns (PostToolUse).")
    print(f"                 {EXPERIMENTAL}.")
    warnings = policy.warnings()
    note = f"; {len(warnings)} warning(s): agent-sentinel validate {shown_path(policy_path)}" if warnings else ""
    print(f"Policy:        {shown_path(policy_path)} (default {policy.default}, "
          f"{len(policy.tools)} tool rule(s){note})")
    print("               Tools have Qwen Code's own names: run_shell_command, read_file, write_file, edit, "
          "web_fetch ... An MCP tool is judged as mcp__<server>__<tool>, as Qwen Code names it.")
    if policy.tool_level_action(qwen_hooks.SHELL_TOOL) == "block":
        print(f"  Warning: the policy blocks Qwen Code's own tool {qwen_hooks.SHELL_TOOL} (it has no rule that "
              "allows it). `agent-sentinel init --template qwen` writes a policy with rules for Qwen Code's tools.")
    if policy.may_ask():
        print("  Note: the policy has rules that ask a person. Qwen Code turns a hook's \"ask\" into a deny where it "
              "cannot prompt, and the hook cannot tell where it runs, so such a call is refused.")
    if any(rule.sources is not None for rule in policy.tools):
        print("  Warning: the policy has rules with \"sources\". Qwen Code does not say where an MCP server was "
              "configured, so those rules refuse every call.")
    if any(rule.name.startswith(qwen_hooks.MCP_NAME_START) for rule in policy.tools):
        print("  Note: an MCP tool whose name ends in \"_\", \"0\" or \"1\" and 6 lowercase letters or digits may be "
              "a name Qwen Code shortened; such a call is judged under the strictest verdict the policy gives any MCP "
              "tool.")
    print(f"Audit log:     {shown_path(audit)} (its records carry \"server\": \"{HOST.name}\")")
    print(f"Session state: {shown_path(state)} (keep it out of the agent's reach)")
    print(f"Failing:       each tool entry has \"{ON_FAILURE}\": \"{BLOCK}\" and a timeout of "
          f"{HOOK_TIMEOUT_SECONDS} s. "
          f"This {NEEDS_VERSION}.")
    if args.scan_all_results:
        print("--scan-all-results changes nothing here: for Qwen Code every tool's result is scanned always.")


def _change_file(path: Path, hooks: dict[str, list[dict[str, Any]]], apply: bool, files: dict[str, str],
                 own: bool = False) -> int:
    """Show, and with `apply` make, the change that leaves `hooks` as agent-sentinel's only entries in a settings
    file. With no hooks, that takes them out (uninstall).

    Every other hook, every other key and every other byte of the file is kept
    (config_file.py). A file that is not strict JSON (comments too), or whose
    "hooks" is not an object of lists, is refused and left as it is. own: the
    user's file, whose folder (~/.qwen) must exist: Qwen Code makes it.
    """
    import difflib

    from . import cli_hook
    from .config_file import create_config, read_config, with_top_level_value, write_config
    from .leaks import redact_value

    removing = not hooks
    if is_system_location(str(path)) or is_system_location(os.path.realpath(path)):
        raise CommandError(f"{path} is where Qwen Code reads the system's settings from, which agent-sentinel does "
                           "not write to: an administrator puts the hooks there by hand")
    config = None
    if path.exists() or path.is_symlink():
        config = read_config(path, for_writing=True)
        old = config.document.get("hooks")
    elif removing:
        raise CommandError(f"there is no file at {path}")
    elif not path.parent.is_dir():
        raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another file with "
                           "--settings" + (". (Has Qwen Code been used by this account?)" if own else ""))
    else:
        old = None
    new = cli_hook.merged_hooks(old, hooks, is_ours)
    print(f"\nSettings file: {shown_path(path)}" + ("" if config is not None else " (does not exist yet; it would "
                                                                              "be created)"))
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
        create_config(path, json.dumps({"hooks": new}, indent=2) + "\n")
        print(f"\nCreated {shown_path(path)}.")
    else:
        backup = write_config(config, with_top_level_value(config, "hooks", new))
        print(f"\nBackup of the original: {shown_path(backup)}")
        print(f"Wrote {shown_path(path)}.")
    if removing:
        print("agent-sentinel's entries are out of the file; every other entry is as it was.")
    else:
        print("Next: restart Qwen Code, list the hooks with /hooks, run agent-sentinel doctor, and try a call the "
              "policy blocks.")
        print(f"To undo: agent-sentinel hook uninstall qwen --settings {shown_path(path)} --apply")
    return EXIT_OK


def _warn_about_project(settings_file: Path, files: dict[str, str]) -> None:
    """For a project's settings file (<project>/.qwen/settings.json): what holds there and not for a user's."""
    if not files or settings_file.parent.name.lower() != FOLDER or _is_user_file(settings_file):
        return
    from .clients import inside_folder

    project = settings_file.parent.parent
    print("Note: this is a project's settings file. Qwen Code runs a project's hooks only after you approve them, "
          "never in a run that cannot ask (-p, --acp), the agent may be able to edit the file, and it protects this "
          "project alone.")
    exposed = [what for what, path in files.items() if inside_folder(path, project)]
    if exposed:
        print(f"Warning: the {', the '.join(exposed)} would be inside the project folder, where the agent's own tools "
              "may be able to change them (and so switch the protection off). Keep them in the agent-sentinel home "
              "folder.")


def _is_user_file(path: Path) -> bool:
    user = user_file()
    return user is not None and os.path.normcase(os.path.abspath(path)) == os.path.normcase(os.path.abspath(user))


def _warn_about_python(python: str, check: Any) -> None:
    """Say so if the hooks could not start agent-sentinel the safe way, or at all."""
    from . import __version__
    from .cli_common import INSTALL_COMMAND

    shown = printable(python, limit=200)
    if check.version is None:
        print(f"\nWarning: {shown} cannot import agent_sentinel when started from another folder, so the hooks would "
              f"fail, and with \"{ON_FAILURE}\": \"{BLOCK}\" Qwen Code then denies every tool call. Install the "
              f"package for that Python first ({INSTALL_COMMAND}, run with that Python; see Install in the README).")
        return
    if not check.isolated:
        print(f"\nWarning: {shown} finds agent_sentinel only in your own site-packages (pip install --user), which "
              "Python's isolated mode (-I) leaves out. So the hooks start it without -I, and a folder named "
              "agent_sentinel in the project Qwen Code works in would run instead. Install the package for all users "
              "or in a virtual environment, then install the hooks again.")
    if check.version != __version__:
        print(f"\nWarning: {shown} has agent-sentinel {printable(check.version, limit=20)} installed, not "
              f"{__version__} (this command); the hooks need {__version__}.")


# ---- what the files say ----------------------------------------------------------------------------

def our_entries(document: Any) -> tuple[list[tuple[str, dict[str, Any], dict[str, Any]]], bool]:
    """agent-sentinel's handlers in a settings document, (event, group, handler), and whether it has more than are
    looked at."""
    from .control_plane import MAX_HOOK_ENTRIES

    hooks = document.get("hooks") if isinstance(document, dict) else None
    if not isinstance(hooks, dict):
        return [], False
    found: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    seen = 0
    for event, groups in hooks.items():
        for group in groups if isinstance(groups, list) else []:
            entries = group.get("hooks") if isinstance(group, dict) else None
            for entry in entries if isinstance(entries, list) else []:
                seen += 1
                if seen > MAX_HOOK_ENTRIES:
                    return found, True
                if is_ours(entry):
                    found.append((str(event), group, entry))
    return found, False


def _read(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """A file's JSON object; (None, None) when it is not there, (None, why) when it cannot be read with certainty."""
    from .config_file import ConfigError, read_config

    if not os.path.lexists(path):
        return None, None
    try:
        document = read_config(path).document
    except ConfigError as exc:
        return None, printable(str(exc).splitlines()[0], limit=200)
    return (document, None) if isinstance(document, dict) else (None, "it is not a JSON object")


def switch_lines(document: dict[str, Any], shown: str, scope: str) -> list[Finding]:
    """What a settings file's "disableAllHooks" does to agent-sentinel's hooks."""
    value = document.get(DISABLE_ALL)
    if value is None or value is False:
        return []
    project = (" (a project's value outranks the user's, and needs no approval; only the system's settings file "
               "outranks it)") if scope == "project" else ""
    said = "true" if value is True else "a value that is no true or false"
    return [("fail", f"{shown} has \"{DISABLE_ALL}\": {said}, which switches every hook off{project}")]


def doctor_lines(version: tuple[int, int, int] | None = None, environ: Mapping[str, str] | None = None,
                 cwd: str | Path | None = None, platform: str | None = None) -> list[Finding]:
    """What doctor says about agent-sentinel's Qwen Code hooks; nothing where Qwen Code has not been used.
    Read-only. Qwen Code is never started, and its version is not asked for."""
    environ = os.environ if environ is None else environ
    if not qwen_present(environ, cwd, platform):
        return []
    project = Path(cwd if cwd is not None else os.getcwd())
    user = user_file(environ, platform)
    places = [(what, scope, path) for what, scope, path in (
        ("your own", "user", user), ("this project's", "project", project / FOLDER / SETTINGS_FILE))
        if path is not None]
    lines: list[Finding] = []
    found: list[tuple[str, Path, list[tuple[str, dict[str, Any], dict[str, Any]]]]] = []
    unread = False
    for what, scope, path in places:
        document, why = _read(path)
        shown = printable(str(path), limit=300)
        if why is not None:
            unread = True
            lines.append(("warn", f"{shown} cannot be read with certainty ({why}), so doctor cannot tell whether hooks "
                                  "are in it or switched off there"))
            continue
        if document is None:
            continue
        lines += switch_lines(document, shown, scope)
        entries, more = our_entries(document)
        if more:
            lines.append(("warn", f"{shown} has more hook entries than doctor reads, so the rest were not looked at"))
        if entries:
            found.append((what, path, entries))
    for variable in SWITCH_VARIABLES:
        if environ.get(variable):
            lines.append(("warn", f"{variable} is set here; Qwen Code started with it set runs no hook at all"))
    if not found:
        lines.append(("warn" if unread else "info",
                      f"no agent-sentinel hook was found in Qwen Code's settings (~/{FOLDER}/{SETTINGS_FILE}, "
                      f"{FOLDER}/{SETTINGS_FILE} here). To check tool calls inside Qwen Code (experimental): "
                      "agent-sentinel hook install qwen --policy POLICY"))
        return lines
    covered: set[str] = set()
    for what, path, entries in found:
        shown = printable(str(path), limit=300)
        events = ", ".join(dict.fromkeys(printable(event, limit=40) for event, _, _ in entries))
        lines.append(("info", f"agent-sentinel's hooks are in {what} file {shown}: {events}"))
        for event, group, entry in entries:
            problems = entry_problems(event, group, entry, platform)
            if not any(level == "fail" for level, _ in problems):
                covered.add(event)
            lines += [(level, f"the {printable(event, limit=40)} entry in {shown}: {problem}. {AGAIN}")
                      for level, problem in problems]
    if {what for what, _, _ in found} == {"this project's"}:
        lines.append(("warn", f"agent-sentinel's Qwen Code hooks are only in this project's {FOLDER}/{SETTINGS_FILE}: "
                              f"they protect this project alone, run only once approved (Qwen Code keeps the approval in "
                              f"~/{FOLDER}/{APPROVALS_FILE}), and the agent may be able to "
                              f"edit the file. Install them in ~/{FOLDER}/{SETTINGS_FILE} as well: agent-sentinel hook "
                              "install qwen"))
    for event in INSTALLED_EVENTS:
        if event in covered:
            continue
        if event == qwen_hooks.PRE_TOOL_USE:
            lines.append(("fail", f"no entry of agent-sentinel's that runs as installed is under {event}, so tool "
                                  f"calls are not checked before they run. {AGAIN}"))
        elif event == qwen_hooks.POST_TOOL_USE:
            lines.append(("warn", f"no working entry under {event}: what tools return is not scanned. {AGAIN}"))
        else:
            lines.append(("warn", f"no working entry under {event}: a session's state is never begun, so its flow "
                                  f"rules count it as having read everything. {AGAIN}"))
    lines += [
        ("warn", f"agent-sentinel's Qwen Code hooks {NEEDS_VERSION}. doctor does not ask Qwen Code its version"),
        ("info", f"{EXPERIMENTAL}. doctor does not read the system's settings files, which outrank every other "
                 "(/etc/qwen-code/settings.json and system-defaults.json; Windows: C:\\ProgramData\\qwen-code; macOS: "
                 "/Library/Application Support/QwenCode), nor know whether Qwen Code is started with --safe-mode or "
                 "--bare, which run no hook"),
    ]
    return lines


INSTALLATION = hosts.Installation(host=HOST, install=install, uninstall=uninstall, is_ours=is_ours,
                                  doctor=doctor_lines, files=hook_files)
