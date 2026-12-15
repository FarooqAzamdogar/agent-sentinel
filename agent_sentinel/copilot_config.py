"""GitHub Copilot's side of `hook install`, `hook uninstall` and `doctor`: its hook files, and what they say.

Written from GitHub's hooks reference for Copilot, the Copilot CLI's
configuration-folder reference, its changelog up to 1.0.119 and VS Code's
hooks pages, as they were read on 2026-12-03; the hooks reference and the
changelog up to 1.0.124 were read again on 2026-12-10 (see "Read again"
below). It has NOT been run against Copilot, and nothing here starts
`copilot`, `gh` or `code`.

The files (copilot_home, policy_folder, managed_settings_file)
--------------------------------------------------------------
    $COPILOT_HOME/hooks/*.json      one user's hook files; COPILOT_HOME is ~/.copilot unless the variable
                                    moves it. They run whatever folder Copilot works in, trusted or not
    $COPILOT_HOME/settings.json     the user's settings, which may hold "hooks" inline
    <repository>/.github/hooks/*.json   a repository's hook files, loaded once its folder is trusted. The
                                    only hooks the cloud agent loads
    <repository>/.github/copilot/settings.json, settings.local.json, and <repository>/.claude/settings.json,
    settings.local.json             a repository's settings: "hooks" inline, and "disableAllHooks"
    /etc/github-copilot/policy.d/*.json   an administrator's policy hooks (Windows:
                                    %ProgramData%\\GitHub\\Copilot\\policy.d): no user and no repository can
                                    switch them off
    /etc/github-copilot/managed-settings.json   an administrator's settings (Windows: %ProgramFiles%\\
                                    GitHubCopilot; macOS: /Library/Application Support/GitHubCopilot)

What `hook install copilot` writes (hook_entries, hook_entry)
-------------------------------------------------------------
A hooks file, {"version": 1, "hooks": {EVENT: [ENTRY]}}, with one entry each
for sessionStart, preToolUse and postToolUse and no matcher, which is how
the reference says to cover every tool. By default the file is
agent-sentinel's own, agent-sentinel.json in the user's hooks folder, so no
other program's file is touched; --settings FILE names another hooks file,
whose other entries are kept. An entry is

    {"type": "command", "bash": LINE, "powershell": LINE, "timeoutSec": 120}

The command is one line for a shell, written for both (posix_line,
powershell_line), and ends with `--event NAME`, the event the entry stands
under: Copilot's payload does not name it. `doctor` judges an entry by the
same definition (entry_problems).

The timeout (HOOK_TIMEOUT_SECONDS)
----------------------------------
Copilot lets a call run when its hook runs past `timeoutSec`, for every event
and for policy hooks too, and no setting changes that. The reference names
no largest value. 120 seconds is written: four times Copilot's default of
30, and twice what the Claude Code and Codex hooks are given, where a timeout
blocks. Longer would only make a person wait longer on a hook that hangs,
before the same unchecked call. What the hook itself waits for is bounded
far inside it: three file locks of at most ten seconds each
(filelock.LOCK_TIMEOUT_SECONDS), and the check of an event of at most 16 MiB.

What `doctor` reads (doctor_lines)
----------------------------------
The hook files and settings above, for agent-sentinel's entries and for what
switches hooks off: "disableAllHooks" at the top of a hooks file (that file
is skipped) or of a repository's settings (every hook but the policy hooks
is skipped), and an administrator's "allowManagedHooksOnly" and
"strictPluginOnlyCustomization". A file that cannot be read with certainty
is "cannot tell", which counts against the installation. Whether Copilot
trusts a folder is in its config.json under a key its documentation does not
name, so doctor says that it cannot tell.

Read again on 2026-12-10
------------------------
The hooks reference now has HTTP hooks too, and says "HTTP `preToolUse`
hooks are fail-open": "a network error, timeout, or non-2xx response falls
through to the default permission flow". `hook install copilot` writes
command hooks only, which the reference calls "fail-closed on errors" for
preToolUse, and doctor reports an entry of any other "type" as one Copilot
does not run as a command. The reference also says "The CLI no longer reads
`~/.copilot/config.json` for hooks": doctor never read hooks there, and reads
STATE_FILE only to name it as where the trusted folders are kept. From 1.0.124
(2026-12-09) the CLI starts "built-in, trusted project, repository-enabled
plugin, managed, and SDK-host extensions without a launch prompt". An
extension is code that runs with the user's privileges, and what it does
outside a tool call reaches no hook: a write into a repository's
`.github/extensions` is `config_write`, and `scan-repo` names the extensions
a repository ships.

Bounds: config_file's for one file, MAX_HOOK_FILES files of a folder,
control_plane.MAX_HOOK_ENTRIES entries of one file.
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

from . import copilot_hooks, hosts
from .cli_common import EXIT_ERROR, EXIT_OK, CommandError, full_path, load_policy, shown_path
from .textutil import printable

HOST = copilot_hooks.HOST
Finding = tuple[str, str]  # ("ok" | "info" | "warn" | "fail", what doctor says)

# Where Copilot keeps one user's files, the variable that moves it, and the files this module knows in it.
FOLDER = ".copilot"
HOME_VARIABLE = "COPILOT_HOME"
HOOKS_FOLDER = "hooks"
OUR_FILE = "agent-sentinel.json"
SETTINGS_FILE = "settings.json"
STATE_FILE = "config.json"  # "internal state such as installed plugins and trusted folders"
MAX_COPILOT_HOME_CHARS = 4096
# A repository's hook files, and the settings files Copilot reads "hooks" and "disableAllHooks" from. For
# the first of each pair the reference says that "disableAllHooks" switches every hook off; for the
# ".local" ones it only says that hooks are read from them.
PROJECT_HOOKS_FOLDER = (".github", "hooks")
PROJECT_SETTINGS = ((".github", "copilot", "settings.json"), (".claude", "settings.json"))
PROJECT_LOCAL_SETTINGS = ((".github", "copilot", "settings.local.json"), (".claude", "settings.local.json"))
# An administrator's policy hooks and settings.
POLICY_FOLDER = "/etc/github-copilot/policy.d"
WINDOWS_POLICY_FOLDER = ("GitHub", "Copilot", "policy.d")
WINDOWS_PROGRAM_DATA = "ProgramData"
MANAGED_SETTINGS_FILE = "managed-settings.json"
MANAGED_SETTINGS = {"linux": "/etc/github-copilot", "darwin": "/Library/Application Support/GitHubCopilot"}
WINDOWS_MANAGED_FOLDER = "GitHubCopilot"
WINDOWS_PROGRAM_FILES = "ProgramFiles"
# The switches: of one file or one repository, and an administrator's.
DISABLE_ALL_HOOKS = "disableAllHooks"
MANAGED_ONLY_SWITCHES = ("allowManagedHooksOnly", "strictPluginOnlyCustomization")

# What `hook install copilot` writes.
FORMAT_VERSION = 1
HOOK_TIMEOUT_SECONDS = 120  # Copilot's own default is 30, and a timeout lets the call run (module docstring)
DEFAULT_TIMEOUT_SECONDS = 30
INSTALLED_EVENTS = (copilot_hooks.SESSION_START, copilot_hooks.PRE_TOOL_USE, copilot_hooks.POST_TOOL_USE)
EVENT_OPTION = "--event"
# The fields of an entry that hold a command line for a shell, and the shell-free pair.
SHELL_FIELDS = ("bash", "powershell", "command")
# The longest command line of a hook entry that is split into words to see whose it is.
MAX_COMMAND_CHARS = 16 * 1024
# How many files of one hooks folder doctor reads.
MAX_HOOK_FILES = 200
# The words `hook install copilot` may write after "hook copilot": the options that take a value, and the switches.
WRITTEN_OPTIONS = ("--policy", "--audit", "--state-dir", "--audit-key-file", "--audit-max-bytes", EVENT_OPTION)
WRITTEN_SWITCHES = ("--no-log-args", "--audit-required", "--monitor")
# How many fields or words that the installer does not write doctor names for one entry.
MAX_SHOWN_DIFFERENCES = 5
AGAIN = "Install the hooks again: agent-sentinel hook install copilot"

# The Copilot CLI versions that brought what the hooks rest on (its changelog).
USER_HOOKS_SINCE = (0, 0, 422)  # hook files in the user's own folder
ASK_SINCE = (1, 0, 4)  # the "ask" decision, and disableAllHooks
ERRORS_DENY_SINCE = (1, 0, 57)  # a preToolUse hook that fails denies the call
ASK_IN_AUTOPILOT_SINCE = (1, 0, 97)  # autopilot mode refuses a call whose hook answers "ask"
EXIT_CODES_ON_WINDOWS_SINCE = (1, 0, 117)  # a PowerShell hook's own exit code reaches Copilot
WRITTEN_AGAINST = (1, 0, 119)

# What PowerShell reads as a single quote besides "'" itself.
_POWERSHELL_QUOTES = "\u2018\u2019\u201a\u201b"
_POWERSHELL_BARE_WORD = re.compile(r"[A-Za-z0-9_./:\\=+~-]+")


# ---- where the files are ---------------------------------------------------------------------------

def copilot_home(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    """The folder Copilot keeps one user's files in: COPILOT_HOME when it is set, .copilot in the user's folder
    otherwise.

    None when COPILOT_HOME is set to something that is no full path (which
    folder Copilot then uses is not for doctor to guess), or when the
    environment names no user folder.
    """
    from . import home

    environ = os.environ if environ is None else environ
    moved = environ.get(HOME_VARIABLE, "")
    if moved:
        if len(moved) > MAX_COPILOT_HOME_CHARS or "\x00" in moved or not home.is_absolute(moved, platform):
            return None
        return Path(moved)
    user = home.user_folder(environ, platform)
    return None if user is None else user / FOLDER


def policy_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> str | None:
    """The folder Copilot reads an administrator's policy hooks from; None when it cannot be told."""
    if (platform or sys.platform) != "win32":
        return POLICY_FOLDER
    data = _system_variable(environ, WINDOWS_PROGRAM_DATA)
    return None if data is None else "\\".join((data, *WINDOWS_POLICY_FOLDER))


def managed_settings_file(environ: Mapping[str, str] | None = None, platform: str | None = None) -> str | None:
    """The file Copilot reads an administrator's settings from on this system; None when it cannot be told.

    On Windows and macOS device management can hold them instead (the
    registry, a profile), which nothing here reads.
    """
    platform = platform or sys.platform
    if platform == "win32":
        files = _system_variable(environ, WINDOWS_PROGRAM_FILES)
        return None if files is None else "\\".join((files, WINDOWS_MANAGED_FOLDER, MANAGED_SETTINGS_FILE))
    folder = MANAGED_SETTINGS["darwin" if platform == "darwin" else "linux"]
    return f"{folder}/{MANAGED_SETTINGS_FILE}"


def _system_variable(environ: Mapping[str, str] | None, name: str) -> str | None:
    value = (os.environ if environ is None else environ).get(name, "")
    if not value or "\x00" in value or len(value) > MAX_COPILOT_HOME_CHARS:
        return None
    return value.rstrip("\\/")


def is_system_location(path: str) -> bool:
    """Whether a path, by its text, is in a folder Copilot reads an administrator's hooks or settings from, on
    any system."""
    text = path.replace("\\", "/").lower().rstrip("/")
    return bool(re.search(r"(^|/)etc/github-copilot(/|$)", text) or re.search(r"/programdata/github/copilot(/|$)", text)
                or re.search(r"/(program files[^/]*|application support)/githubcopilot(/|$)", text))


def copilot_present(environ: Mapping[str, str] | None = None, cwd: str | Path | None = None,
                    platform: str | None = None) -> bool:
    """Whether Copilot has been used by this account or is set up in this folder: its own folder in the user's,
    or .github/hooks or .github/copilot here.

    Without one doctor says nothing about Copilot and leaves the system's files alone.
    """
    project = Path(cwd if cwd is not None else os.getcwd())
    folders = [project.joinpath(*PROJECT_HOOKS_FOLDER), project / ".github" / "copilot"]
    user = copilot_home(environ, platform)
    if user is not None:
        folders.append(user)
    return any(folder.is_dir() for folder in folders)


def hook_files() -> list[str]:
    """The hook files of this account and this folder that `hook install copilot` would write, for the texts
    that name them."""
    user = copilot_home()
    own = str(user / HOOKS_FOLDER / OUR_FILE) if user is not None else f"~/{FOLDER}/{HOOKS_FOLDER}/{OUR_FILE}"
    return [own, "/".join((*PROJECT_HOOKS_FOLDER, OUR_FILE))]


# ---- the hook entry --------------------------------------------------------------------------------

def posix_line(words: list[str]) -> str:
    """A command's words as the one line of an entry's "bash" field, each quoted as a POSIX shell reads it."""
    return " ".join(shlex.quote(word) for word in words)


def powershell_line(words: list[str]) -> str:
    """A command's words as the one line of an entry's "powershell" field: `& 'program' 'word' ...`.

    Every word is in single quotes, inside which PowerShell (5.1 and 7
    alike) reads nothing but the quote itself, written twice. What a native
    program is then handed is where Windows PowerShell goes wrong: it drops
    an empty word, loses a double quote and misreads a backslash before the
    closing quote it adds. A word with any of those, with a line break, or
    with one of the typographic quotes PowerShell also takes for a single
    quote, is refused (CommandError): keep agent-sentinel and the policy in a
    folder without them.
    """
    quoted = []
    for word in words:
        if (not word or word.endswith("\\") or any(ch in word for ch in '"\r\n\x00')
                or any(ch in word for ch in _POWERSHELL_QUOTES)):
            raise CommandError(f"the path {printable(word, limit=200)} cannot be written into a command line for "
                               "PowerShell (it is empty, ends with a backslash, or holds a double quote, a "
                               "typographic quote or a line break); use a folder without it")
        quoted.append("'" + word.replace("'", "''") + "'")
    return "& " + " ".join(quoted)


def powershell_words(line: str) -> list[str]:
    """The words of a PowerShell line as plain as the one powershell_line writes; [] for any other line.

    `& 'a' 'b''c' d`: an optional call operator, then words in single quotes
    (a doubled quote is one quote) or bare words of letters, digits and the
    signs of a path. Anything PowerShell would read as more than a word (a
    variable, a pipe, a second command, double quotes) makes the line one
    this reader does not claim to understand.
    """
    text = line.strip()
    if text.startswith("&"):
        text = text[1:]
    words: list[str] = []
    at = 0
    while at < len(text):
        if text[at] in " \t":
            at += 1
            continue
        if text[at] == "'":
            parts = []
            at += 1
            while True:
                end = text.find("'", at)
                if end < 0:
                    return []
                parts.append(text[at:end])
                at = end + 1
                if text[at:at + 1] != "'":
                    break
                parts.append("'")
                at += 1
            words.append("".join(parts))
        else:
            found = _POWERSHELL_BARE_WORD.match(text, at)
            if found is None:
                return []
            words.append(found.group())
            at = found.end()
        if at < len(text) and text[at] not in " \t":
            return []
    return words


def hook_entry(event: str, words: list[str]) -> dict[str, Any]:
    """The hook entry for one event: the command line that runs `agent-sentinel hook copilot --event EVENT`,
    for both shells, and how long Copilot waits for it."""
    words = [*words, EVENT_OPTION, event]
    return {"type": "command", "bash": posix_line(words), "powershell": powershell_line(words),
            "timeoutSec": HOOK_TIMEOUT_SECONDS}


def hook_entries(words: list[str]) -> dict[str, list[dict[str, Any]]]:
    """The "hooks" of a Copilot hooks file with only agent-sentinel's entries: event -> entries.

    No entry has a matcher: every tool's call is judged, and every tool's
    result is scanned, because nothing says how Copilot names the tools of an
    MCP server, so no matcher could pick them out. permissionRequest is left
    out: its input is not documented, and every call it carries has passed
    preToolUse.
    """
    return {event: [hook_entry(event, words)] for event in INSTALLED_EVENTS}


def command_words(entry: Any) -> list[list[str]]:
    """Every command line of a hook entry, as words: its shell fields, each as its shell reads it, and its
    exec form."""
    if not isinstance(entry, dict):
        return []
    from .launch import shell_words

    found = []
    for key in SHELL_FIELDS:
        line = entry.get(key)
        if not isinstance(line, str):
            continue
        line = line[:MAX_COMMAND_CHARS]
        if key != "powershell":
            found.append(shell_words(line))
        if key != "bash":
            found.append(powershell_words(line))
    program, args = entry.get("exec"), entry.get("args", [])
    if isinstance(program, str) and isinstance(args, list) and all(isinstance(word, str) for word in args):
        found.append([program, *args])
    return [words for words in found if words]


def is_ours(entry: Any) -> bool:
    """Whether a hook entry runs `agent-sentinel hook copilot`, in any of its command lines."""
    return any(hosts.runs_our_hook(words, HOST) for words in command_words(entry))


def named_event(entry: Any) -> str | None:
    """The event one of agent-sentinel's entries names with --event; None when it names none, or not one."""
    names = {_named_in(words) for words in command_words(entry) if hosts.runs_our_hook(words, HOST)}
    return names.pop() if len(names) == 1 else None


def _named_in(words: list[str]) -> str | None:
    """The event the words of a hook command name with --event (the last, as the command line reads it)."""
    given = [words[index + 1] for index, word in enumerate(words[:-1]) if word == EVENT_OPTION]
    given += [word[len(EVENT_OPTION) + 1:] for word in words if word.startswith(EVENT_OPTION + "=")]
    return given[-1] if given else None


def entry_problems(event: str, entry: dict[str, Any], matcher: Any = None,
                   platform: str | None = None) -> list[Finding]:
    """What is wrong with one of agent-sentinel's entries, held against what `hook install copilot` writes."""
    shown = printable(event, limit=40)
    if event in copilot_hooks.OTHER_PAYLOAD_EVENTS:
        return [("fail", f"it is written under {shown}: for that spelling Copilot sends its other payload, which "
                         f"this hook does not read, so every such event is refused. `hook install copilot` writes "
                         f"{event[0].lower() + event[1:]}")]
    if event not in copilot_hooks.EVENTS:
        return [("warn", f"it is written under {shown}, an event this hook does not answer: every such event ends "
                         "with exit code 2, which denies a call only for preToolUse and permissionRequest")]
    problems: list[Finding] = []
    if entry.get("type", "command") != "command":
        problems.append(("fail", "its \"type\" is not \"command\", so Copilot does not run it as a command"))
    windows = (platform or sys.platform) == "win32"
    here, there = ("powershell", "bash") if windows else ("bash", "powershell")
    runs = here if isinstance(entry.get(here), str) else "command" if isinstance(entry.get("command"), str) else None
    if runs is None:
        named = named_event(entry)
        if named != event:
            problems.append(("fail", _other_event(named, shown)))
        if "exec" in entry:
            problems.append(("info", "it is written with \"exec\", which only the Copilot CLI runs: the cloud agent "
                                     "ignores such an entry"))
        else:
            problems.append(("fail", f"it has no \"{here}\" and no \"command\", so Copilot has nothing to run on "
                                     "this system"))
    else:
        problems += _line_problems(runs, entry[runs], True, platform, event)
    if isinstance(entry.get(there), str):
        problems += _line_problems(there, entry[there], False, platform, event)
    elif runs == here and not isinstance(entry.get("command"), str):
        problems.append(("warn", f"it has no \"{there}\" where `hook install copilot` writes one, so Copilot has "
                                 "nothing to run for it on a system that reads that line"))
    timeout = entry.get("timeoutSec", entry.get("timeout"))
    if timeout is None:
        problems.append(("warn", f"it has no \"timeoutSec\", so Copilot waits {DEFAULT_TIMEOUT_SECONDS} seconds and "
                                 f"then lets the call run. `hook install copilot` writes {HOOK_TIMEOUT_SECONDS}"))
    elif isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        problems.append(("warn", "its \"timeoutSec\" is no number, so doctor cannot tell how long Copilot waits "
                                 "before it lets the call run"))
    elif timeout <= 0:
        problems.append(("fail", f"its \"timeoutSec\" is {timeout:g}, which leaves the hook no time to answer, and "
                                 "Copilot lets a call run when its hook has not answered in time"))
    elif timeout < HOOK_TIMEOUT_SECONDS:
        problems.append(("warn", f"its \"timeoutSec\" is {timeout:g}: after that long Copilot lets the call run. "
                                 f"`hook install copilot` writes {HOOK_TIMEOUT_SECONDS}"))
    elif timeout > HOOK_TIMEOUT_SECONDS:
        problems.append(("warn", f"its \"timeoutSec\" is {timeout:g} where `hook install copilot` writes "
                                 f"{HOOK_TIMEOUT_SECONDS}: a hook that hangs holds a call that much longer"))
    for holder in (entry.get("matcher"), matcher):
        if holder is None:
            continue
        said = printable(holder, limit=80) if isinstance(holder, str) else "a value that is no text"
        if event == copilot_hooks.PRE_TOOL_USE:
            problems.append(("fail", f"its matcher is {said}: calls of the tools it leaves out are not checked. "
                                     "`hook install copilot` writes preToolUse without a matcher"))
        elif event == copilot_hooks.POST_TOOL_USE:
            problems.append(("fail", f"its matcher is {said}: what the tools it leaves out return is not scanned. "
                                     "`hook install copilot` writes postToolUse without a matcher"))
        else:
            problems.append(("warn", f"its matcher is {said} where `hook install copilot` writes none, so Copilot "
                                     "may not run it for every session"))
    written = hook_entry(event, [])
    unknown = [key for key in entry if key not in written and key not in ("command", "exec", "args", "timeout",
                                                                         "matcher")]
    for key in unknown[:MAX_SHOWN_DIFFERENCES]:
        problems.append(("warn", f"it has \"{printable(key, limit=40)}\", a field `hook install copilot` does not "
                                 "write, which may decide whether or how Copilot runs the entry"))
    return problems


def line_words(key: str, line: str) -> list[str] | None:
    """The words of one command line of an entry, when the WHOLE line is what `hook install copilot` writes for
    those words (posix_line for "bash", powershell_line for "powershell", either for "command"); None for any
    other line.

    A line that starts the hook and then goes on (`... | Out-Null; exit 0`, `... >/dev/null; exit 0`) is not
    such a line: what follows the hook decides what Copilot is answered.
    """
    if len(line) > MAX_COMMAND_CHARS:
        return None
    from .launch import shell_words

    readers = {"bash": ((shell_words, posix_line),), "powershell": ((powershell_words, powershell_line),)}
    for read, write in readers.get(key, (*readers["bash"], *readers["powershell"])):
        words = read(line)
        try:
            if words and write(words) == line:
                return words
        except CommandError:
            continue
    return None


def _other_event(named: str | None, under: str) -> str:
    said = f"names {printable(named, limit=40)}" if named else "names no event, or not one"
    return (f"its command {said} with {EVENT_OPTION}, and it is written under {under}: the hook refuses what it is "
            "sent there")


def _line_problems(key: str, line: str, runs_here: bool, platform: str | None, event: str) -> list[Finding]:
    """What is wrong with one command line of an entry: "fail" for the line Copilot runs on this system, "warn"
    for the other system's."""
    words = line_words(key, line)
    if words is None or not hosts.runs_our_hook(words, HOST):
        where = ("which is the line Copilot runs on this system, so the hook does not run here or its answer is "
                 "lost" if runs_here else "which Copilot runs on a system that reads that line (the cloud agent "
                 "reads \"bash\"): the hook does not run there or its answer is lost")
        return [("fail" if runs_here else "warn",
                 f"its \"{key}\" is not the command line `hook install copilot` writes (it does not start "
                 f"agent-sentinel's hook, or more than the hook's command is on the line), {where}")]
    problems: list[Finding] = []
    if _named_in(words) != event:
        problems.append(("fail" if runs_here else "warn",
                         f"in \"{key}\", {_other_event(_named_in(words), printable(event, limit=40))}"))
    return problems + [("warn", f"its \"{key}\" {problem}") for problem in _words_problems(words, platform)]


def _words_problems(words: list[str], platform: str | None) -> list[str]:
    """What the words of a line that runs the hook hold that hosts.hook_words does not write."""
    from . import home
    from .wrapping import ISOLATED_MODULE, PLAIN_MODULE, command_start

    problems = []
    start = command_start(words) or 0
    if words[1:start] not in (ISOLATED_MODULE, PLAIN_MODULE):
        problems.append("starts agent-sentinel another way than `hook install copilot` writes (the full path of a "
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
        problems.append("has words `hook install copilot` does not write "
                        f"({', '.join(unknown[:MAX_SHOWN_DIFFERENCES])})")
    return problems


# ---- hook install copilot, hook uninstall copilot --------------------------------------------------

def install(args: Any) -> int:
    """`agent-sentinel hook install copilot`: show (and with --apply make) the change to a hooks file, by
    default agent-sentinel's own in the user's hooks folder; with --managed --out FILE, write the hooks as a
    new file for an administrator."""
    from . import audit_chain, cli_hook, home

    if args.scan_subagent_reports:
        raise CommandError("--scan-subagent-reports is for Claude Code; Copilot's hooks see a subagent's own tool "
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
    _change_file(_target(args.settings), hooks, args.apply, files, own=args.settings is None)
    _warn_about_python(words[0], python)
    return EXIT_OK


def uninstall(args: Any) -> int:
    """`agent-sentinel hook uninstall copilot --settings FILE`: take agent-sentinel's entries out of a hooks file."""
    return _change_file(Path(full_path(args.settings)), {}, args.apply, {})


def _target(settings: str | None) -> Path:
    """The hooks file to change: the one --settings names, or agent-sentinel's own in the user's hooks folder."""
    if settings is not None:
        return Path(full_path(settings))
    user = copilot_home()
    if user is None:
        raise CommandError(f"{HOME_VARIABLE} is set to something that is no full path, or no user folder is known, "
                           "so agent-sentinel cannot tell where Copilot reads your hooks from; name the file with "
                           "--settings FILE")
    return user / HOOKS_FOLDER / OUR_FILE


def _managed_target(args: Any) -> Path | None:
    """The file `--managed --out FILE` writes, or None without --managed. Never a place Copilot reads from."""
    if not args.managed:
        if args.out is not None:
            raise CommandError("--out is the file of --managed; without --managed the hooks go into a hooks file "
                               "(--settings FILE)")
        return None
    if not args.out:
        raise CommandError("--managed needs --out FILE: agent-sentinel writes the hooks to a file you name, never "
                           "to the policy folder Copilot reads them from")
    if args.settings is not None or args.apply:
        raise CommandError("--managed writes a new file (--out FILE); it takes neither --settings nor --apply")
    path = full_path(args.out)
    for spelling in (args.out, path, os.path.realpath(path)):
        if is_system_location(spelling):
            raise CommandError(f"--out {printable(path, limit=300)} is in a folder Copilot reads an administrator's "
                               "hooks or settings from. agent-sentinel does not write there: give --out a file "
                               "elsewhere, and have an administrator put it in place")
    return Path(path)


def _file_text(hooks: dict[str, Any]) -> str:
    return json.dumps({"version": FORMAT_VERSION, "hooks": hooks}, indent=2) + "\n"


def _write_managed(path: Path, hooks: dict[str, Any]) -> int:
    """Write the hooks as a new hooks file, and say where an administrator must put it and why."""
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
    print(f"\nWrote {shown_path(path)}: the hooks as a Copilot hooks file. It does nothing where it is.")
    print("\nAn administrator must put it into the folder Copilot reads policy hooks from, under a name that ends "
          "in .json:")
    print(f"  Windows       C:\\{WINDOWS_PROGRAM_DATA}\\" + "\\".join(WINDOWS_POLICY_FOLDER) + f"\\{OUR_FILE}")
    print(f"  macOS, Linux  {POLICY_FOLDER}/{OUR_FILE}  (owned by root, and not writable by its group or by others: "
          "Copilot skips a policy file that is)")
    print("\nWhy: a repository's \"disableAllHooks\" switches off every hook but the policy hooks, a user cannot "
          "disable them, and in a sandboxed session they run outside the sandbox.")
    print("What it does not do: a policy hook that runs past its timeout lets the call run like any other. The "
          "cloud agent reads no policy folder. And the hooks name this account's policy, audit log and state "
          "folder, and this Python: another user's Copilot runs the same entries, and every call of theirs is "
          "refused unless their account can use those files.")
    print("\nNext: once the file is in place, take agent-sentinel's entries out of your own hooks file "
          f"(agent-sentinel hook uninstall copilot --settings FILE --apply; with both, each call is checked "
          "twice), start a new Copilot session, and run agent-sentinel doctor.")
    return EXIT_OK


def _print_header(policy_path: str, policy: Any, audit: str, state: str, args: Any) -> None:
    print("GitHub Copilot hooks: agent-sentinel checks every tool call Copilot hands its hooks before it runs, and "
          "what every tool returns.")
    print("                      Written from Copilot's documentation and the CLI's changelog "
          f"({version_text(WRITTEN_AGAINST)}); not run against Copilot.")
    warnings = policy.warnings()
    note = f"; {len(warnings)} warning(s): agent-sentinel validate {shown_path(policy_path)}" if warnings else ""
    rules = f"default {policy.default}, {len(policy.tools)} tool rule(s){note}"
    print(f"Policy:        {shown_path(policy_path)} ({rules})")
    print("               Tools have Copilot's own names: bash, powershell, view, create, edit, glob, grep, "
          "web_fetch, task. How it names an MCP server's tools is not documented.")
    blocked = [tool for tool in copilot_hooks.SHELL_TOOLS if policy.tool_level_action(tool) == "block"]
    if blocked:
        print(f"  Warning: the policy blocks Copilot's own tools {', '.join(blocked)} (it has no rule that allows "
              "them). `agent-sentinel init --template copilot` writes a policy with rules for them.")
    if policy.may_ask():
        print("  Note: the policy has rules that ask a person. The Copilot CLI then shows its own prompt; the cloud "
              "agent and the CLI's autopilot mode refuse the call instead, and the hook never learns the answer, "
              "so approval memory does not apply.")
    if any(rule.sources is not None for rule in policy.tools):
        print("  Warning: the policy has rules with \"sources\". Copilot does not say where an MCP server comes "
              "from, so those rules refuse every call.")
    print(f"Audit log:     {shown_path(audit)} (its records carry \"server\": \"{HOST.name}\")")
    print(f"Session state: {shown_path(state)} (keep it out of the agent's reach)")
    print(f"Timeout:       a hook that runs past its timeoutSec ({HOOK_TIMEOUT_SECONDS} seconds as written here) "
          "lets the call run. No setting of Copilot changes that.")
    print(f"Needs Copilot CLI {version_text(ERRORS_DENY_SINCE)} or later, on Windows "
          f"{version_text(EXIT_CODES_ON_WINDOWS_SINCE)}: only from there does a hook that cannot start or crashes "
          "deny the call.")
    if not args.managed:
        print(f"A repository's settings can switch these hooks off (\"{DISABLE_ALL_HOOKS}\"). Only an "
              "administrator's policy hooks stay on: --managed --out FILE writes the hooks for one to put there.")
    if args.scan_all_results:
        print("--scan-all-results changes nothing here: for Copilot every tool's result is scanned always.")


def merged_hooks(existing: Any, ours: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """A hooks file's "hooks" with agent-sentinel's entries replaced by `ours`; every other entry kept as it is.

    An entry is agent-sentinel's when it runs `agent-sentinel hook copilot`
    (is_ours): directly under its event, as Copilot's own format has it, or
    inside a group with a "hooks" list, as Claude Code's format has it and
    Copilot also reads. They are taken out under every event; an event with
    nothing else under it goes too.
    """
    if existing is None:
        existing = {}
    if not isinstance(existing, dict):
        raise CommandError('"hooks" in the file is not an object ({ ... }); fix it by hand first')
    merged: dict[str, Any] = {}
    for event, entries in existing.items():
        if not isinstance(entries, list):
            raise CommandError(f'"hooks.{printable(event, limit=40)}" in the file is not a list, and Copilot '
                               "rejects such a file; fix it by hand first")
        kept = [entry for entry in (_without_ours(entry) for entry in entries) if entry is not None]
        if entries and not kept and event not in ours:
            continue  # only agent-sentinel's entries were under this event
        merged[event] = kept
    for event, entries in ours.items():
        merged[event] = [*merged.get(event, []), *entries]
    return merged


def _without_ours(entry: Any) -> Any:
    """An entry as it is, None when it is agent-sentinel's; a group without agent-sentinel's handlers."""
    if is_ours(entry):
        return None
    if not isinstance(entry, dict) or not isinstance(entry.get("hooks"), list):
        return entry
    kept = [handler for handler in entry["hooks"] if not is_ours(handler)]
    if len(kept) == len(entry["hooks"]):
        return entry
    return {**entry, "hooks": kept} if kept else None


def _change_file(path: Path, hooks: dict[str, list[dict[str, Any]]], apply: bool, files: dict[str, str],
                 own: bool = False) -> int:
    """Show, and with `apply` make, the change that leaves `hooks` as agent-sentinel's only entries in a hooks file.

    With no hooks, that takes them out (uninstall). Every other entry, and
    every other byte of the file, is kept (config_file.py). A file that is
    not strict JSON, whose "version" is not 1 or whose "hooks" is not an
    object of lists is refused: Copilot rejects such a file too, and a
    settings file with hooks written inline is not one this command edits.
    own: the file is agent-sentinel's own in the user's hooks folder, whose
    folder is made if only it is missing.
    """
    import difflib

    from . import cli_hook
    from .config_file import create_config, read_config, with_top_level_value, write_config
    from .leaks import redact_value

    removing = not hooks
    if is_system_location(str(path)) or is_system_location(os.path.realpath(path)):
        raise CommandError(f"{path} is in a folder Copilot reads an administrator's hooks or settings from, which "
                           "agent-sentinel does not write to; see hook install copilot --managed")
    config = None
    make_folder = False
    if path.exists() or path.is_symlink():
        config = read_config(path, for_writing=True)
        version = config.document.get("version")
        if version != FORMAT_VERSION or isinstance(version, bool):
            raise CommandError(f"{path} is not a Copilot hooks file (its \"version\" is not {FORMAT_VERSION}). "
                               "Hooks written inline in a settings file are not edited by this command: give a "
                               "file of the hooks folder, or none, and agent-sentinel uses one of its own")
        old = config.document.get("hooks")
    elif removing:
        raise CommandError(f"there is no file at {path}")
    elif not path.parent.is_dir():
        if not (own and path.parent.parent.is_dir()):
            raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another file "
                               "with --settings" + (". (Has Copilot been used by this account?)" if own else ""))
        make_folder = True
        old = None
    else:
        old = None
    new = merged_hooks(old, hooks)
    print(f"\nHooks file: {shown_path(path)}" + ("" if config is not None else " (does not exist yet; it would be "
                                                                           "created)"))
    _warn_about_project(path, files)
    if config is not None and config.document.get(DISABLE_ALL_HOOKS) is not None and not removing:
        print(f"Warning: this file has \"{DISABLE_ALL_HOOKS}\" at its top. If it is true, Copilot skips the whole "
              "file, agent-sentinel's entries included.")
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
        if make_folder:
            try:
                path.parent.mkdir()
            except OSError as exc:
                raise CommandError(f"cannot create the folder {path.parent}: {exc.strerror or exc}; nothing was "
                                   "changed") from exc
            print(f"Created the folder {shown_path(path.parent)}")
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
        print("Next: start a new Copilot session (in the CLI, /env lists the hooks it loaded), run agent-sentinel "
              "doctor, and try a call the policy blocks.")
        print(f"To undo: agent-sentinel hook uninstall copilot --settings {shown_path(path)} --apply")
    return EXIT_OK


def _warn_about_project(hooks_file: Path, files: dict[str, str]) -> None:
    """For a repository's hooks file (<repository>/.github/hooks/...): what holds there and not for a user's."""
    if not files or tuple(part.lower() for part in hooks_file.parent.parts[-2:]) != PROJECT_HOOKS_FOLDER:
        return
    from .clients import inside_folder

    project = hooks_file.parent.parent.parent
    print("Note: this is a repository's hooks file. Copilot loads it only once the folder is trusted, a "
          f"repository's settings can switch it off (\"{DISABLE_ALL_HOOKS}\"), and whoever can change the repository "
          "can change it. The cloud agent reads this folder and no other, ignores \"powershell\" entries, and "
          "would need agent-sentinel and these paths inside its own machine.")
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
              f"fail, and Copilot CLI {version_text(ERRORS_DENY_SINCE)} and later then deny every tool call. "
              f"Install the package for that Python first ({INSTALL_COMMAND}, run with that Python; see Install in "
              "the README).")
        return
    if not check.isolated:
        print(f"\nWarning: {shown} finds agent_sentinel only in your own site-packages (pip install --user), which "
              "Python's isolated mode (-I) leaves out. So the hooks start it without -I, and a folder named "
              "agent_sentinel in the project Copilot works in would run instead. Install the package for all users "
              "or in a virtual environment, then install the hooks again.")
    if check.version != __version__:
        print(f"\nWarning: {shown} has agent-sentinel {printable(check.version, limit=20)} installed, not "
              f"{__version__} (this command); the hooks need {__version__}.")


# ---- what the files say ----------------------------------------------------------------------------

def version_text(version: tuple[int, ...]) -> str:
    """A Copilot CLI version as it is written: 1.0.119."""
    return ".".join(str(part) for part in version)


def our_entries(document: Any) -> tuple[list[tuple[str, dict[str, Any], Any]], bool]:
    """agent-sentinel's entries in a hooks document: (event, entry, the matcher of the group it is in or None),
    and whether the file has more entries than are looked at."""
    from .control_plane import MAX_HOOK_ENTRIES

    hooks = document.get("hooks") if isinstance(document, dict) else None
    if not isinstance(hooks, dict):
        return [], False
    found: list[tuple[str, dict[str, Any], Any]] = []
    seen = 0
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            inner = entry.get("hooks") if isinstance(entry, dict) else None
            for handler, matcher in ([(entry, None)] if not isinstance(inner, list) else
                                     [(handler, entry.get("matcher")) for handler in inner]):
                seen += 1
                if seen > MAX_HOOK_ENTRIES:
                    return found, True
                if is_ours(handler):
                    found.append((event, handler, matcher))
    return found, False


def switch_of(document: Any, key: str = DISABLE_ALL_HOOKS) -> bool | None:
    """What a file says with a switch at its top: True, False (also when it is not there), None when the value
    is not one a reader can be sure of."""
    value = document.get(key, False) if isinstance(document, dict) else None
    return value if isinstance(value, bool) else None


class _Read:
    """What doctor read of the files of one run: each document, or why it could not be read."""

    def __init__(self) -> None:
        self.lines: list[Finding] = []
        self.unread: list[str] = []
        self.unreadable: dict[str, str] = {}  # each file that could not be read with certainty, and why
        self._documents: dict[str, dict[str, Any] | None] = {}

    def document(self, path: str | Path) -> dict[str, Any] | None:
        """A file's JSON object, read once; None when it is not there, or cannot be read (which is then said)."""
        from .config_file import ConfigError, read_config

        path = str(path)
        if path in self._documents:
            return self._documents[path]
        found = None
        if os.path.lexists(path):
            try:
                found = read_config(Path(path)).document
            except ConfigError as exc:
                self.unread.append(path)
                self.unreadable[path] = printable(str(exc).splitlines()[0], limit=200)
        self._documents[path] = found
        return found

    def unread_lines(self, switches: tuple[str, ...] = ()) -> list[Finding]:
        """A line for each file that could not be read. `switches`: the files that can switch agent-sentinel's
        hooks off, where a file that cannot be read counts as one that does: a failure."""
        lines: list[Finding] = []
        for path, why in self.unreadable.items():
            shown = printable(path, limit=300)
            if path in switches:
                lines.append(("fail", f"{shown} cannot be read with certainty ({why}), and it is a file that can "
                                      "switch agent-sentinel's hooks off, so doctor cannot tell whether they run. "
                                      "Repair the file"))
            else:
                lines.append(("warn", f"{shown} cannot be read with certainty ({why}), so doctor cannot tell "
                                      "whether hooks are in it or whether it switches hooks off. Copilot rejects a "
                                      "hooks file that is not valid JSON"))
        return lines

    def folder(self, folder: str | Path) -> list[str]:
        """The *.json files of a hooks folder, by name; at most MAX_HOOK_FILES, and the rest is said."""
        try:
            names = sorted(name for name in os.listdir(folder) if name.lower().endswith(".json"))
        except FileNotFoundError:
            return []
        except OSError as exc:
            self.unread.append(str(folder))
            self.lines.append(("warn", f"the folder {printable(folder, limit=300)} cannot be listed "
                                       f"({exc.strerror or type(exc).__name__}), so doctor cannot tell whether hooks "
                                       "are in it"))
            return []
        if len(names) > MAX_HOOK_FILES:
            self.lines.append(("warn", f"the folder {printable(folder, limit=300)} holds more than {MAX_HOOK_FILES} "
                                       "hook files, so the rest were not looked at"))
        return [_joined(str(folder), name) for name in names[:MAX_HOOK_FILES]]


def _joined(folder: str, name: str) -> str:
    return folder.rstrip("\\/") + ("\\" if "\\" in folder else "/") + name


def doctor_lines(version: tuple[int, int, int] | None = None, environ: Mapping[str, str] | None = None,
                 cwd: str | Path | None = None, platform: str | None = None, system: str | None = None,
                 managed: str | None = None) -> list[Finding]:
    """What doctor says about agent-sentinel's Copilot hooks; nothing where Copilot has not been used. Read-only.

    `system` stands in for the policy folder and `managed` for the
    administrator's settings file in tests (policy_folder and
    managed_settings_file otherwise); `version` is the Copilot CLI's, when
    the operator gave it. Copilot is never started.
    """
    environ = os.environ if environ is None else environ
    if not copilot_present(environ, cwd, platform):
        return []
    read = _Read()
    project = Path(cwd if cwd is not None else os.getcwd())
    user = copilot_home(environ, platform)
    system = policy_folder(environ, platform) if system is None else system
    managed = managed_settings_file(environ, platform) if managed is None else managed
    # (what, the file, the layer, whether its hooks are written inline in a settings file)
    places: list[tuple[str, str, str, bool]] = []
    if system is not None:
        places += [("the policy folder's", path, "policy", False) for path in read.folder(system)]
    if user is None:
        read.lines.append(("warn", f"{HOME_VARIABLE} is set to something that is no full path, so doctor cannot "
                                   "tell which folder Copilot reads your hooks and settings from"))
    else:
        places += [("your own", path, "user", False) for path in read.folder(user / HOOKS_FOLDER)]
        places.append(("your own", str(user / SETTINGS_FILE), "user", True))
    places += [("this repository's", path, "project", False)
               for path in read.folder(project.joinpath(*PROJECT_HOOKS_FOLDER))]
    settings = [(str(project.joinpath(*parts)), certain) for group, certain in
                ((PROJECT_SETTINGS, True), (PROJECT_LOCAL_SETTINGS, False)) for parts in group]
    places += [("this repository's", path, "project", True) for path, _ in settings]
    found: list[tuple[str, str, str, list[Any], dict[str, Any]]] = []
    claude_code_hooks = []
    for what, path, layer, inline in places:
        document = read.document(path)
        if document is None:
            continue
        entries, more = our_entries(document)
        if more:
            read.lines.append(("warn", f"{printable(path, limit=300)} has more hook entries than doctor reads, so "
                                       "the rest were not looked at"))
        if entries:
            found.append((what, path, layer, entries, document))
        if inline and layer == "project" and _holds_claude_code_hooks(document):
            claude_code_hooks.append(path)
    lines = read.lines
    for path in claude_code_hooks:
        lines.append(("warn", f"{printable(path, limit=300)} holds agent-sentinel's Claude Code hooks, and Copilot "
                              "loads that file too. `hook claude-code` cannot read Copilot's calls as Claude Code's "
                              "and refuses them, so in this folder Copilot's tool calls are denied. Keep the Claude "
                              "Code hooks in your own ~/.claude/settings.json, which Copilot does not read"))
    if not found:
        lines += read.unread_lines()
        own = printable(str(user / HOOKS_FOLDER), limit=300) if user is not None else f"~/{FOLDER}/{HOOKS_FOLDER}"
        lines.append(("warn" if read.unread else "info",
                      f"no agent-sentinel hook was found in Copilot's hook files (the policy folder, {own}, "
                      f"{'/'.join(PROJECT_HOOKS_FOLDER)} here, and the settings files). To check tool calls inside "
                      "Copilot: agent-sentinel hook install copilot --policy POLICY"))
        return lines
    in_policy = any(layer == "policy" for _, _, layer, _, _ in found)
    switches = _switch_lines(read, settings, user, managed, in_policy)
    # Policy hooks stay on whatever a repository's, a user's or an administrator's settings say.
    lines += read.unread_lines(() if in_policy else (
        *(path for path, _ in settings), *([str(user / SETTINGS_FILE)] if user is not None else []),
        *([managed] if managed is not None else [])))
    lines += switches
    checked = False
    for what, path, layer, entries, document in found:
        lines += _file_lines(what, path, layer, entries, document, user, platform)
        skipped = switch_of(document) is not False
        checked = checked or (not skipped and any(event == copilot_hooks.PRE_TOOL_USE for event, _, _ in entries))
    if not checked:
        lines.append(("fail", "none of agent-sentinel's entries that Copilot loads is under preToolUse, so no tool "
                              "call is checked before it runs. Install the hooks again: agent-sentinel hook install "
                              "copilot"))
    lines.append(("warn", "a hook that runs past its timeout lets the call run on GitHub Copilot, for every event "
                          "and for policy hooks too, and no setting changes that. A call that Copilot let through "
                          "this way has no record in the audit log"))
    lines += _version_lines(version, platform)
    lines.append(("info", "doctor reads hook files and settings files only: it does not see policies set in the "
                          "Windows registry or a macOS profile, a plugin's hooks, hooks in an agent's own file, VS "
                          "Code's settings (chat.useHooks), or which harness a VS Code session uses (only the "
                          "Copilot one runs these hooks). In the cloud agent only the repository's .github/hooks "
                          "are loaded. How Copilot names an MCP server's tools is not documented: protect MCP "
                          "servers with the proxy (agent-sentinel wrap), which does not depend on a hook. This "
                          "adapter was written from Copilot's documentation and the CLI's changelog "
                          f"({version_text(WRITTEN_AGAINST)}) and has not run against Copilot"))
    return lines


def _holds_claude_code_hooks(document: dict[str, Any]) -> bool:
    """Whether a settings document holds an entry that runs `agent-sentinel hook claude-code`."""
    from . import cli_hook
    from .control_plane import MAX_HOOK_ENTRIES

    hooks = document.get("hooks")
    if not isinstance(hooks, dict):
        return False
    seen = 0
    for groups in hooks.values():
        for group in groups if isinstance(groups, list) else []:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            for handler in handlers if isinstance(handlers, list) else [group]:
                seen += 1
                if seen > MAX_HOOK_ENTRIES:
                    return False
                if cli_hook.is_our_handler(handler):
                    return True
    return False


def _switch_lines(read: _Read, settings: list[tuple[str, bool]], user: Path | None, managed: str | None,
                  in_policy: bool) -> list[Finding]:
    """The switches that turn hooks off whatever is installed: a repository's, the user's, an administrator's."""
    lines: list[Finding] = []
    spared = ("Policy hooks are not affected, and agent-sentinel's are among them" if in_policy else
              "Only an administrator's policy hooks stay on: agent-sentinel hook install copilot --managed")
    for path, certain in settings:
        value = switch_of(read.document(path) or {})
        shown = printable(path, limit=300)
        if value is True and certain:
            lines.append(("info" if in_policy else "fail",
                          f"{'' if in_policy else 'switched off: '}{shown} has \"{DISABLE_ALL_HOOKS}\": true: in "
                          "this repository the Copilot CLI skips every hook from every other source, a user's own "
                          f"included. {spared}"))
        elif value is True:
            lines.append(("info" if in_policy else "fail",
                          f"{shown} has \"{DISABLE_ALL_HOOKS}\": true. Copilot's documentation does not say whether "
                          f"it reads the switch from this file, so doctor counts it as set. {spared}"))
        elif value is None:
            lines.append(("warn" if in_policy else "fail",
                          f"\"{DISABLE_ALL_HOOKS}\" in {shown} is no true or false, so doctor cannot tell "
                          "whether hooks are switched off in this repository"))
    if user is not None:
        own = str(user / SETTINGS_FILE)
        value = switch_of(read.document(own) or {})
        if value is True:
            lines.append(("warn" if in_policy else "fail",
                          f"{printable(own, limit=300)} has \"{DISABLE_ALL_HOOKS}\": true. Copilot's "
                          "documentation does not say what the switch does in a user's settings, so doctor counts "
                          "it as set: your hooks may not run. Remove the line"))
        elif value is None:
            lines.append(("warn" if in_policy else "fail",
                          f"\"{DISABLE_ALL_HOOKS}\" in {printable(own, limit=300)} is no true or false, so "
                          "doctor cannot tell whether your hooks run"))
    if managed is not None:
        document = read.document(managed)
        for key in MANAGED_ONLY_SWITCHES:
            value = switch_of(document or {}, key)
            if value is True and not in_policy:
                lines.append(("fail", f"switched off: the administrator's settings ({printable(managed, limit=300)}) "
                                      f"have \"{key}\": true: Copilot runs no hook of a user or a repository. An "
                                      "administrator can install agent-sentinel's as policy hooks: agent-sentinel "
                                      "hook install copilot --managed"))
            elif value is None:
                lines.append(("warn" if in_policy else "fail",
                              f"\"{key}\" in the administrator's settings ({printable(managed, limit=300)}) "
                              "is no true or false, so doctor cannot tell whether a user's hooks run"))
    return lines


def _file_lines(what: str, path: str, layer: str, entries: list[Any], document: dict[str, Any], user: Path | None,
                platform: str | None) -> list[Finding]:
    """One file that holds agent-sentinel's entries: where, which guarantee holds there, and what is wrong."""
    shown = printable(path, limit=300)
    events = ", ".join(dict.fromkeys(printable(entry[0], limit=40) for entry in entries))
    lines: list[Finding] = [("info", f"agent-sentinel's hooks are in {what} file {shown}: {events}")]
    off = switch_of(document)
    if off is True:
        lines.append(("fail", f"switched off: {shown} has \"{DISABLE_ALL_HOOKS}\": true at its top, so Copilot skips "
                              "the whole file. Remove the line"))
    elif off is None:
        lines.append(("fail", f"\"{DISABLE_ALL_HOOKS}\" at the top of {shown} is no true or false, so doctor cannot "
                              "tell whether Copilot skips the file"))
    if layer == "policy":
        lines.append(("ok", "policy hooks: a repository's settings do not switch them off and a user cannot disable "
                            "them. (On macOS and Linux Copilot skips a policy file that root does not own or that "
                            "others can write; doctor does not check that.)"))
    elif layer == "user":
        lines.append(("ok", "a user's hooks run in every folder, trusted or not. A repository's settings can still "
                            f"switch them off (\"{DISABLE_ALL_HOOKS}\")"))
    else:
        state = printable(str(user / STATE_FILE), limit=300) if user is not None else STATE_FILE
        lines.append(("warn", "Copilot loads a repository's hooks only once its folder is trusted. It keeps the "
                              f"trusted folders in {state}, under a key its documentation does not name, so doctor "
                              "cannot tell whether this folder is trusted. In the CLI, /env lists the hooks that "
                              "were loaded"))
    for event, entry, matcher in entries:
        for level, problem in entry_problems(event, entry, matcher, platform):
            again = "" if level == "info" else f". {AGAIN}"
            lines.append((level, f"the {printable(event, limit=40)} entry in {shown}: {problem}{again}"))
    return lines


def _version_lines(version: tuple[int, int, int] | None, platform: str | None = None) -> list[Finding]:
    """What a Copilot CLI of this version does not do for the hooks; or, unknown, which versions they need."""
    windows = (platform or sys.platform) == "win32"
    floor = EXIT_CODES_ON_WINDOWS_SINCE if windows else ERRORS_DENY_SINCE
    needs = (f"a preToolUse hook that cannot start or crashes denies the call from Copilot CLI "
             f"{version_text(ERRORS_DENY_SINCE)} on" + (f", and a PowerShell hook's exit code reaches Copilot from "
                                                        f"{version_text(EXIT_CODES_ON_WINDOWS_SINCE)} on" if windows
                                                        else "") + "; an older one lets the call run. The CLI's "
             f"autopilot mode refuses a call whose hook answers \"ask\" from {version_text(ASK_IN_AUTOPILOT_SINCE)} "
             "on")
    if version is None:
        return [("info", f"doctor does not start Copilot, so it does not know its version: {needs}. To have it "
                         "judged, give what `copilot --version` prints with --copilot-version. (VS Code and the "
                         "cloud agent bring a Copilot of their own, whose version doctor is not told.)")]
    this = f"Copilot CLI {version_text(version)}"
    if version < USER_HOOKS_SINCE:
        return [("fail", f"{this} is older than {version_text(USER_HOOKS_SINCE)}, the first that reads hook files "
                         "from the user's folder: agent-sentinel's hooks may not run at all. Update Copilot")]
    if version < ASK_SINCE:
        return [("fail", f"{this} is older than {version_text(ASK_SINCE)}, the first that knows a hook's \"ask\" "
                         f"and \"{DISABLE_ALL_HOOKS}\": a call the policy asks a person about may run unasked, and "
                         "a failed hook lets the call run. Update Copilot")]
    lines: list[Finding] = []
    if version < floor:
        lines.append(("warn", f"{this} is older than {version_text(floor)}: {needs}. The hook's own refusals are "
                              "still read. Update Copilot"))
    else:
        lines.append(("ok", f"{this}: a preToolUse hook that cannot start, crashes or ends with another exit code "
                            "denies the call. One that runs past its timeout still lets it run"))
    if version < ASK_IN_AUTOPILOT_SINCE:
        lines.append(("warn", f"{this} is older than {version_text(ASK_IN_AUTOPILOT_SINCE)}, the first whose "
                              "autopilot mode is recorded to refuse a call whose hook answers \"ask\": in autopilot "
                              "a call the policy asks a person about is not known to be refused, and may run "
                              "unasked. Update Copilot, or use a policy that asks about nothing"))
    return lines


INSTALLATION = hosts.Installation(host=HOST, install=install, uninstall=uninstall, is_ours=is_ours,
                                  doctor=doctor_lines, files=hook_files)
