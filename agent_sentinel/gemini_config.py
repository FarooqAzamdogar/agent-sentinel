"""Gemini CLI's side of `hook install`, `hook uninstall` and `doctor` (EXPERIMENTAL): its settings files, and what
they say about hooks.

Written from Gemini CLI's hooks reference and overview, its configuration reference and its hook runner (see
gemini_hooks.py), as they were read on 2026-12-04. It has NOT been run against Gemini CLI, and nothing here
starts `gemini`.

The files (user_file)
---------------------
    ~/.gemini/settings.json           one user's settings, with its "hooks"
    <project>/.gemini/settings.json   a project's, which override the user's. Gemini CLI fingerprints a
                                      project's hooks and warns before one that is new or changed runs
    /etc/gemini-cli/settings.json     the system's (Windows: C:\\ProgramData\\gemini-cli; macOS:
                                      /Library/Application Support/GeminiCli), which override every other.
                                      agent-sentinel never writes there

Whether a project's "hooks" are added to the user's or replace them is not documented.

What `hook install gemini` writes (hook_groups, handler)
--------------------------------------------------------
Under "hooks", the groups Gemini CLI reads (Claude Code's shape): BeforeTool and AfterTool with the matcher
".*" (a regular expression: every tool), and SessionStart with no matcher, each with one handler

    {"name": "agent-sentinel", "type": "command", "command": LINE, "timeout": 60000}

The timeout is in milliseconds; 60000 is Gemini CLI's own default, written out so that doctor can hold an entry
to it. A hook past its timeout lets the call run: there is no setting that makes it block. The command is one
line for the shell Gemini CLI runs hooks with: on Windows PowerShell (pwsh.exe, else powershell.exe), which gets
`& 'python' 'word' ...` (the runner adds the line that hands on the exit code); elsewhere bash, which gets the
words quoted for a POSIX shell. Every other key of the file, and every other hook, is kept as it is.

What `doctor` reads (doctor_lines)
----------------------------------
The user's and this project's settings.json: agent-sentinel's entries and how they differ from what install
writes, which events are covered, and the switches that turn hooks off ("hooksConfig": {"enabled": false},
or the hook's name in "hooksConfig": {"disabled": [...]}). A file that cannot be read with certainty is
"cannot tell". The system's settings file is not read.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import gemini_hooks, hosts
from .cli_common import EXIT_ERROR, EXIT_OK, CommandError, full_path, load_policy, shown_path
from .textutil import printable

HOST = gemini_hooks.HOST
Finding = tuple[str, str]  # ("ok" | "info" | "warn" | "fail", what doctor says)

FOLDER = ".gemini"
SETTINGS_FILE = "settings.json"
MAX_COMMAND_CHARS = 16 * 1024
MAX_SHOWN_DIFFERENCES = 5

# What `hook install gemini` writes.
HOOK_NAME = "agent-sentinel"
HOOK_TIMEOUT_MS = 60_000  # Gemini CLI's own default, in milliseconds
TOOL_MATCHER = ".*"
TOOL_EVENTS = (gemini_hooks.BEFORE_TOOL, gemini_hooks.AFTER_TOOL)
INSTALLED_EVENTS = (gemini_hooks.SESSION_START, *TOOL_EVENTS)
# Matchers that take in every tool, read as Gemini CLI reads them (a regular expression), or no matcher at all.
EVERY_TOOL = (None, "", "*", TOOL_MATCHER)
# The switches of the configuration reference.
HOOKS_CONFIG = "hooksConfig"
ENABLED = "enabled"
DISABLED = "disabled"
WRITTEN_OPTIONS = ("--policy", "--audit", "--state-dir", "--audit-key-file", "--audit-max-bytes")
WRITTEN_SWITCHES = ("--no-log-args", "--audit-required", "--monitor")
AGAIN = "Install the hooks again: agent-sentinel hook install gemini"

HOOKS_SINCE = "v0.26.0 (hooks on by default, Google's blog of 2026-01-28)"
WRITTEN_FROM = "Gemini CLI's documentation and source as read on 2026-12-04"
EXPERIMENTAL = "EXPERIMENTAL: written from " + WRITTEN_FROM + " and never run against Gemini CLI"
FAILS_OPEN = ("a hook that runs past its timeout or cannot be started lets the call run on Gemini CLI, and so does "
              "one that crashes before agent-sentinel answers (exit code 1, no JSON); no setting changes that")


# ---- where the files are ---------------------------------------------------------------------------

def gemini_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    """~/.gemini of this account; None when the environment names no user folder."""
    from . import home

    user = home.user_folder(environ, platform)
    return None if user is None else user / FOLDER


def user_file(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    folder = gemini_folder(environ, platform)
    return None if folder is None else folder / SETTINGS_FILE


def gemini_present(environ: Mapping[str, str] | None = None, cwd: str | Path | None = None,
                   platform: str | None = None) -> bool:
    """Whether Gemini CLI has been used by this account or is set up in this folder: a .gemini folder in either."""
    folders = [Path(cwd if cwd is not None else os.getcwd()) / FOLDER]
    user = gemini_folder(environ, platform)
    if user is not None:
        folders.append(user)
    try:
        return any(folder.is_dir() for folder in folders)
    except OSError:
        return True  # there, and the system will not say what it is: look


def is_system_location(path: str) -> bool:
    """Whether a path, by its text, is in a folder Gemini CLI reads the system's settings from, on any system."""
    text = path.replace("\\", "/").lower().rstrip("/")
    return bool(re.search(r"(^|/)etc/gemini-cli(/|$)", text) or re.search(r"/programdata/gemini-cli(/|$)", text)
                or re.search(r"/application support/geminicli(/|$)", text))


def hook_files() -> list[str]:
    """The settings files of this account and this folder, for the texts that name them."""
    user = user_file()
    return [str(user) if user is not None else f"~/{FOLDER}/{SETTINGS_FILE}", f"{FOLDER}/{SETTINGS_FILE}"]


# ---- the hook entry --------------------------------------------------------------------------------

def command_line(words: list[str], platform: str | None = None) -> str:
    """A command's words as the one line of a handler's "command", for the shell Gemini CLI runs hooks with here."""
    from .copilot_config import posix_line, powershell_line

    return powershell_line(words) if (platform or sys.platform) == "win32" else posix_line(words)


def line_words(line: str, platform: str | None = None) -> list[str] | None:
    """The words of a command line when the WHOLE line is what command_line writes for them; None otherwise."""
    from .copilot_config import powershell_words
    from .launch import shell_words

    if len(line) > MAX_COMMAND_CHARS:
        return None
    words = powershell_words(line) if (platform or sys.platform) == "win32" else shell_words(line)
    try:
        return words if words and command_line(words, platform) == line else None
    except CommandError:
        return None


def handler(words: list[str], platform: str | None = None) -> dict[str, Any]:
    """The handler that runs `agent-sentinel hook gemini`: its name, the command line and the timeout."""
    return {"name": HOOK_NAME, "type": "command", "command": command_line(words, platform), "timeout": HOOK_TIMEOUT_MS}


def hook_groups(words: list[str], platform: str | None = None) -> dict[str, list[dict[str, Any]]]:
    """The "hooks" of a settings file with only agent-sentinel's entries: event -> matcher groups."""
    entry = handler(words, platform)
    groups: dict[str, list[dict[str, Any]]] = {gemini_hooks.SESSION_START: [{"hooks": [dict(entry)]}]}
    for event in TOOL_EVENTS:
        groups[event] = [{"matcher": TOOL_MATCHER, "hooks": [dict(entry)]}]
    return groups


def is_ours(entry: Any) -> bool:
    """Whether a handler runs `agent-sentinel hook gemini`, read as a POSIX line or as PowerShell's."""
    from .copilot_config import powershell_words
    from .launch import shell_words

    if not isinstance(entry, dict) or not isinstance(entry.get("command"), str):
        return False
    line = entry["command"][:MAX_COMMAND_CHARS]
    return any(hosts.runs_our_hook(words, HOST) for words in (shell_words(line), powershell_words(line)) if words)


def entry_problems(event: str, group: dict[str, Any], entry: dict[str, Any],
                   platform: str | None = None) -> list[Finding]:
    """What is wrong with one of agent-sentinel's handlers, held against what `hook install gemini` writes."""
    if event not in gemini_hooks.EVENTS:
        return [("warn", f"it is written under {printable(event, limit=40)}, an event this hook does not answer: "
                         "every such event is refused")]
    problems: list[Finding] = []
    if entry.get("type") != "command":
        problems.append(("fail", "its \"type\" is not \"command\", so Gemini CLI does not run it as a command"))
    words = line_words(entry["command"], platform)
    if words is None or not hosts.runs_our_hook(words, HOST):
        problems.append(("fail", "its \"command\" is not the line `hook install gemini` writes on this system (more "
                                 "than the hook's command is on it, or it is written for another shell): the hook "
                                 "may not run, or its answer may be lost"))
    else:
        problems += [("warn", problem) for problem in _words_problems(words, platform)]
    timeout = entry.get("timeout")
    if timeout is None:
        problems.append(("info", f"it has no \"timeout\", so Gemini CLI waits its default of {HOOK_TIMEOUT_MS} ms"))
    elif isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        problems.append(("warn", "its \"timeout\" is no number, so doctor cannot tell how long Gemini CLI waits"))
    elif timeout < HOOK_TIMEOUT_MS:
        problems.append(("warn", f"its \"timeout\" is {timeout:g} ms where `hook install gemini` writes "
                                 f"{HOOK_TIMEOUT_MS}: a hook past it lets the call run"))
    matcher = group.get("matcher")
    if event in TOOL_EVENTS and matcher not in EVERY_TOOL:
        said = printable(matcher, limit=80) if isinstance(matcher, str) else "a value that is no text"
        problems.append(("fail", f"its matcher is {said}: the tools it leaves out are not checked. `hook install "
                                 f"gemini` writes \"{TOOL_MATCHER}\""))
    if event == gemini_hooks.SESSION_START and matcher not in EVERY_TOOL:
        problems.append(("warn", "its matcher leaves out some session starts, whose state is then never begun"))
    if entry.get("name") != HOOK_NAME:
        problems.append(("info", f"its \"name\" is not \"{HOOK_NAME}\", the name doctor looks for in "
                                 f"\"{HOOKS_CONFIG}\": {{\"{DISABLED}\": [...]}}"))
    return problems


def _words_problems(words: list[str], platform: str | None) -> list[str]:
    """What the words of a line that runs the hook hold that hosts.hook_words does not write."""
    from . import home
    from .wrapping import ISOLATED_MODULE, PLAIN_MODULE, command_start

    problems = []
    start = command_start(words) or 0
    if words[1:start] not in (ISOLATED_MODULE, PLAIN_MODULE):
        problems.append("starts agent-sentinel another way than `hook install gemini` writes (the full path of a "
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
        shown = ", ".join(unknown[:MAX_SHOWN_DIFFERENCES])
        problems.append(f"has words `hook install gemini` does not write ({shown})")
    return problems


# ---- hook install gemini, hook uninstall gemini ----------------------------------------------------

def install(args: Any) -> int:
    """`agent-sentinel hook install gemini`: show (and with --apply make) the change to a settings file, by default
    ~/.gemini/settings.json."""
    from . import audit_chain, cli_hook, home

    if args.scan_subagent_reports:
        raise CommandError("--scan-subagent-reports is for Claude Code; Gemini CLI's hooks scan what every tool "
                           "returns")
    if args.managed or args.out is not None:
        raise CommandError("--managed and --out are for Claude Code and Cursor; for Gemini CLI an administrator "
                           "puts the hooks into the system's settings.json by hand (see the README)")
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
    _print_header(policy_path, policy, audit, state, args)
    files = {"policy": policy_path, "audit log": audit, "state folder": state}
    if key_file is not None:
        files["audit key file"] = key_file
    _change_file(_target(args.settings), hook_groups(words), args.apply, files, own=args.settings is None)
    from .copilot_config import _warn_about_python

    _warn_about_python(words[0], python)
    return EXIT_OK


def uninstall(args: Any) -> int:
    """`agent-sentinel hook uninstall gemini --settings FILE`: take agent-sentinel's entries out of a settings file."""
    return _change_file(Path(full_path(args.settings)), {}, args.apply, {})


def _target(settings: str | None) -> Path:
    if settings is not None:
        return Path(full_path(settings))
    user = user_file()
    if user is None:
        raise CommandError("no user folder is known, so agent-sentinel cannot tell where ~/.gemini is; name the file "
                           "with --settings FILE")
    return user


def _print_header(policy_path: str, policy: Any, audit: str, state: str, args: Any) -> None:
    print("Gemini CLI hooks: agent-sentinel checks every tool call before it runs (BeforeTool), and what every tool "
          "returns (AfterTool).")
    print(f"                  {EXPERIMENTAL}.")
    warnings = policy.warnings()
    note = f"; {len(warnings)} warning(s): agent-sentinel validate {shown_path(policy_path)}" if warnings else ""
    print(f"Policy:        {shown_path(policy_path)} (default {policy.default}, "
          f"{len(policy.tools)} tool rule(s){note})")
    print("               Tools have Gemini CLI's own names: run_shell_command, read_file, write_file, replace, "
          "web_fetch ... An MCP tool is judged as mcp__<server>__<tool>, with the server Gemini CLI names.")
    if policy.tool_level_action(gemini_hooks.SHELL_TOOL) == "block":
        print(f"  Warning: the policy blocks Gemini CLI's own tool {gemini_hooks.SHELL_TOOL} (it has no rule that "
              "allows it). `agent-sentinel init --template gemini` writes a policy with rules for Gemini CLI's tools.")
    if policy.may_ask():
        print("  Note: the policy has rules that ask a person. Gemini CLI documents no \"ask\" answer for a hook, so "
              "such a call is refused.")
    if any(rule.sources is not None for rule in policy.tools):
        print("  Warning: the policy has rules with \"sources\". Gemini CLI does not say where an MCP server was "
              "configured, so those rules refuse every call.")
    print(f"Audit log:     {shown_path(audit)} (its records carry \"server\": \"{HOST.name}\")")
    print(f"Session state: {shown_path(state)} (keep it out of the agent's reach)")
    print(f"Failing:       every entry has a timeout of {HOOK_TIMEOUT_MS} ms. Gemini CLI fails open: {FAILS_OPEN}.")
    if args.scan_all_results:
        print("--scan-all-results changes nothing here: for Gemini CLI every tool's result is scanned always.")


def _change_file(path: Path, hooks: dict[str, list[dict[str, Any]]], apply: bool, files: dict[str, str],
                 own: bool = False) -> int:
    """Show, and with `apply` make, the change that leaves `hooks` as agent-sentinel's only entries in a settings
    file. With no hooks, that takes them out (uninstall).

    Every other hook, every other key and every other byte of the file is kept
    (config_file.py). A file that is not strict JSON (comments too), or whose
    "hooks" is not an object of lists, is refused and left as it is. own: the
    user's file, whose folder (~/.gemini) must exist: Gemini CLI makes it.
    """
    import difflib

    from . import cli_hook
    from .config_file import create_config, read_config, with_top_level_value, write_config
    from .leaks import redact_value

    removing = not hooks
    if is_system_location(str(path)) or is_system_location(os.path.realpath(path)):
        raise CommandError(f"{path} is where Gemini CLI reads the system's settings from, which agent-sentinel does "
                           "not write to: an administrator puts the hooks there by hand")
    config = None
    if path.exists() or path.is_symlink():
        config = read_config(path, for_writing=True)
        old = config.document.get("hooks")
    elif removing:
        raise CommandError(f"there is no file at {path}")
    elif not path.parent.is_dir():
        raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another file with "
                           "--settings" + (". (Has Gemini CLI been used by this account?)" if own else ""))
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
        print("Next: restart Gemini CLI, list the hooks with /hooks panel, run agent-sentinel doctor, and try a call "
              "the policy blocks.")
        print(f"To undo: agent-sentinel hook uninstall gemini --settings {shown_path(path)} --apply")
    return EXIT_OK


def _warn_about_project(settings_file: Path, files: dict[str, str]) -> None:
    """For a project's settings file (<project>/.gemini/settings.json): what holds there and not for a user's."""
    if not files or settings_file.parent.name.lower() != FOLDER or _is_user_file(settings_file):
        return
    from .clients import inside_folder

    project = settings_file.parent.parent
    print("Note: this is a project's settings file. Gemini CLI warns before a project's new or changed hook runs, "
          "the agent may be able to edit the file, and it protects this project alone.")
    exposed = [what for what, path in files.items() if inside_folder(path, project)]
    if exposed:
        print(f"Warning: the {', the '.join(exposed)} would be inside the project folder, where the agent's own tools "
              "may be able to change them (and so switch the protection off). Keep them in the agent-sentinel home "
              "folder.")


def _is_user_file(path: Path) -> bool:
    user = user_file()
    return user is not None and os.path.normcase(os.path.abspath(path)) == os.path.normcase(os.path.abspath(user))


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
    """What a settings file's "hooksConfig" does to agent-sentinel's hooks."""
    config = document.get(HOOKS_CONFIG)
    if config is None:
        return []
    if not isinstance(config, dict):
        return [("fail", f"{shown} has a \"{HOOKS_CONFIG}\" that is not an object, so whether it switches the hooks "
                         "off cannot be told")]
    lines: list[Finding] = []
    project = " (a project's settings override the user's)" if scope == "project" else ""
    enabled = config.get(ENABLED)
    if enabled is not None and enabled is not True:
        said = "false" if enabled is False else "a value that is no true or false"
        lines.append(("fail", f"{shown} has \"{HOOKS_CONFIG}\": {{\"{ENABLED}\": {said}}}, which switches every "
                              f"hook off{project}"))
    disabled = config.get(DISABLED)
    if disabled is not None:
        if not isinstance(disabled, list) or not all(isinstance(name, str) for name in disabled):
            lines.append(("fail", f"{shown} has a \"{HOOKS_CONFIG}.{DISABLED}\" that is not a list of names, so "
                                  "whether it switches agent-sentinel's hooks off cannot be told"))
        elif any(name == HOOK_NAME or "agent-sentinel" in name or "agent_sentinel" in name for name in disabled):
            lines.append(("fail", f"{shown} names agent-sentinel's hook in \"{HOOKS_CONFIG}.{DISABLED}\", which "
                                  f"switches it off{project}"))
        elif disabled:
            lines.append(("info", f"{shown} switches off {len(disabled)} hook(s) by name "
                                  f"(\"{HOOKS_CONFIG}.{DISABLED}\"), none of them agent-sentinel's"))
    return lines


def doctor_lines(version: tuple[int, int, int] | None = None, environ: Mapping[str, str] | None = None,
                 cwd: str | Path | None = None, platform: str | None = None) -> list[Finding]:
    """What doctor says about agent-sentinel's Gemini CLI hooks; nothing where Gemini CLI has not been used.
    Read-only. Gemini CLI is never started, and its version is not asked for."""
    environ = os.environ if environ is None else environ
    if not gemini_present(environ, cwd, platform):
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
    if not found:
        lines.append(("warn" if unread else "info",
                      f"no agent-sentinel hook was found in Gemini CLI's settings (~/{FOLDER}/{SETTINGS_FILE}, "
                      f"{FOLDER}/{SETTINGS_FILE} here). To check tool calls inside Gemini CLI (experimental): "
                      "agent-sentinel hook install gemini --policy POLICY"))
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
        lines.append(("warn", f"agent-sentinel's Gemini CLI hooks are only in this project's {FOLDER}/{SETTINGS_FILE}: "
                              "they protect this project alone, and the agent may be able to edit the file. Install "
                              f"them in ~/{FOLDER}/{SETTINGS_FILE} as well: agent-sentinel hook install gemini"))
    for event in INSTALLED_EVENTS:
        if event in covered:
            continue
        if event == gemini_hooks.BEFORE_TOOL:
            lines.append(("fail", f"no entry of agent-sentinel's that runs as installed is under {event}, so tool "
                                  f"calls are not checked before they run. {AGAIN}"))
        elif event == gemini_hooks.AFTER_TOOL:
            lines.append(("warn", f"no working entry under {event}: what tools return is not scanned. {AGAIN}"))
        else:
            lines.append(("warn", f"no working entry under {event}: a session's state is never begun, so its flow "
                                  f"rules count it as having read everything. {AGAIN}"))
    lines += [
        ("warn", FAILS_OPEN[0].upper() + FAILS_OPEN[1:]),
        ("info", f"{EXPERIMENTAL}. Hooks are on by default since Gemini CLI {HOOKS_SINCE}; doctor does not ask Gemini "
                 "CLI its version, and does not read the system's settings file, which overrides every other "
                 "(/etc/gemini-cli/settings.json; Windows: C:\\ProgramData\\gemini-cli; macOS: /Library/Application "
                 "Support/GeminiCli)"),
    ]
    return lines


INSTALLATION = hosts.Installation(host=HOST, install=install, uninstall=uninstall, is_ours=is_ours,
                                  doctor=doctor_lines, files=hook_files)
