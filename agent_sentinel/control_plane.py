"""Can the agent reach agent-sentinel's own files? The control-plane checks of `doctor`. Read-only.

The control plane is what decides whether agent-sentinel protects anything:
the policies, the pins files and the changes waiting beside them, the audit
logs, the Claude Code hook's state folder, the proxies' session groups
(<home>/sessions), the proxies' env files and approver programs, and the home
folder that holds most of them. An agent
that can write one of them can switch the protection off or hide what it did:
rewrite the policy, mark a changed tool as pinned, make an approver say yes.

So is the installation agent-sentinel runs from (Installation): the package
folder, the site-packages folder that holds it, whose "*.pth" and "*.start"
files and sitecustomize Python runs at every start, a virtual environment's pyvenv.cfg,
and the standard library and the interpreter beside them. An agent that can
write there needs no policy to agree: it rewrites the code that reads one.
These are the real paths of the running program, found with the standard
library (running_installation), never names guessed from a configuration.

doctor looks for four ways in. None of them opens a file; the permissions are
read with stat, and the site-packages folder is listed for its start-up files.

* server_reaches: a server given a folder that holds one of them (a
  filesystem server started on the home folder can write the policy), as
  an argument or as the host side of a container's mount (docker run -v
  HOST:/data, --mount type=bind,src=HOST,dst=/data).
* roots_holding: an allow_args "type": "path" root of a policy that holds one.
* writable_by: a policy that lets a write call name one of them. It is a dry
  run of Policy.evaluate (the policy-wide deny_args, the tool rules and the
  default, without flows) for Write, Edit, MultiEdit and NotebookEdit (Claude
  Code's tools) and write_file, edit_file and move_file (the reference
  filesystem server's); a call the policy would allow outright is reported.
  For the installation, only where the account doctor runs as can really
  write (can_write): a system-wide Python is no file of the agent's to
  change, whatever a policy says, while a per-user or conda one is.
* permission_lines: on POSIX, one that other users can read or change, or
  that another user owns; on Windows, an AGENT_SENTINEL_HOME outside the
  user profile, which does not get the profile's private permissions. For
  the installation (installation_permission_lines), a part of it or a folder
  above it that other users can change; reading it is no finding.

And two things by name: an AGENT_SENTINEL_HOME that is not a folder called
.agent-sentinel (home_name_lines), and a development or editable install,
whose package folder is not inside a site-packages folder
(development_install_lines). The templates' rules cover neither.

The last part of the module is about Claude Code alone: what can switch
agent-sentinel's hooks off, or decide a tool call before them (override_lines).
Where Claude Code reads managed settings from (managed_sources: a file and a
drop-in folder, the Windows registry, macOS managed preferences), whether the
hooks are there or in a user's or a project's file, which "disableAllHooks"
Claude Code uses, the folders it loads session-written mods from, and how
each hook entry fails. It is read from files, the registry and the
environment; Claude Code is never started. managed_location names the system
folders that `hook install --managed` must never write into.

Every check is bounded: at most MAX_CONTROL_FILES files, MAX_DRY_RUNS policy
evaluations, MAX_PATH_ARGUMENTS arguments of one server, MAX_STARTUP_FILES
start-up files of the installation, MAX_HOOK_ENTRIES hook entries of a
settings file, MAX_DROP_IN_FILES managed drop-in files, MAX_FOLDER_ENTRIES
entries of a folder that is listed.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
import stat
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import clients, commands, config_file, home, jsonutil, launch
from .config_file import ConfigError, read_config
from .matchers import PathMatcher
from .policy import Policy
from .textutil import printable

# The write calls a policy is dry-run with, and the arguments that name the file. Each tool name once: Gemini
# CLI's and Qwen Code's write_file name the file "file_path", and their templates hold "path" too. The last line
# came with 0.12: Factory Droid's Create (its hooks reference), Gemini CLI's replace and Qwen Code's edit.
WRITE_CALLS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Write", ("file_path",)), ("Edit", ("file_path",)), ("MultiEdit", ("file_path",)),
    ("NotebookEdit", ("notebook_path",)), ("write_file", ("path",)), ("edit_file", ("path",)),
    ("move_file", ("source", "destination")),
    ("Create", ("file_path",)), ("replace", ("file_path",)), ("edit", ("file_path",)),
)
MAX_CONTROL_FILES = 1000
MAX_DRY_RUNS = 20_000
MAX_PATH_ARGUMENTS = 1000
MAX_SHOWN = 5  # files named in one line; the rest are counted
MAX_FOLDER_DEPTH = 128
MAX_STARTUP_FILES = 32  # start-up files of the installation's site-packages folder that the dry run names
MAX_HOOK_COMMAND_CHARS = 16 * 1024  # of a hook's "command" text that is split into words
# Claude Code's settings files, relative to the folder it keeps the user's in (home.claude_config_folder) and
# to the project (the current folder).
USER_SETTINGS = (Path("settings.json"),)
PROJECT_SETTINGS = (Path(".claude") / "settings.json", Path(".claude") / "settings.local.json")
# Claude Code's own state file in the user's folder (claude_state), and how large it may be.
CLAUDE_STATE = Path(".claude.json")
MAX_CLAUDE_STATE_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class ControlFile:
    """One file (or folder) of the control plane: what it is, its full path, and whose it is."""

    what: str  # "policy", "pins file", "changes waiting beside the pins file", "audit log", ...
    path: str  # full, as written
    whose: str = ""  # "claude-desktop: files", "the Claude Code hook", "agent-sentinel home folder"
    folder: bool = False
    # The paths a write call would name to change it, where that is not the file itself or any file inside
    # the folder: in a site-packages folder only the start-up files count, not every package beside them.
    targets: tuple[str, ...] = ()

    def shown(self) -> str:
        return f"the {self.what} {printable(self.path, limit=300)}" + (f" ({self.whose})" if self.whose else "")


def path_key(path: str) -> str:
    """A path as the system compares it: normalised, and without case on Windows."""
    return os.path.normcase(os.path.normpath(path))


def unique(files: Iterable[ControlFile]) -> tuple[list[ControlFile], bool]:
    """The files without repeats (by path), at most MAX_CONTROL_FILES; and whether some were left out."""
    seen: dict[str, ControlFile] = {}
    over = False
    for found in files:
        if not found.path or not home.is_absolute(found.path):
            continue
        key = path_key(found.path)
        if key in seen:
            continue
        if len(seen) >= MAX_CONTROL_FILES:
            over = True
            break
        seen[key] = found
    return list(seen.values()), over


# ---- servers that are given a folder holding one ------------------------------------------------

class FolderIndex:
    """Each folder above a control file, and the files below it: "which of them is inside this folder?" at once."""

    def __init__(self, files: list[ControlFile]) -> None:
        self._below: dict[str, list[ControlFile]] = {}
        for found in files:
            key = path_key(found.path)
            for _ in range(MAX_FOLDER_DEPTH):
                self._below.setdefault(key, []).append(found)
                parent = os.path.dirname(key)
                if parent == key:
                    break
                key = parent

    def inside(self, folder: str) -> list[ControlFile]:
        """The control files that are `folder` or inside it."""
        return self._below.get(path_key(folder), [])


def _path_arguments(args: list[str]) -> list[str]:
    """The arguments of a server command that are full paths (or the value of an option such as --root=PATH),
    and the host side of what a container is given: "HOST:/data" (docker run -v, also written -vHOST:/data or
    --volume=HOST:/data) and "type=bind,src=HOST,dst=/data" (--mount)."""
    found = []
    for arg in args[:MAX_PATH_ARGUMENTS]:
        value = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
        if arg.startswith("-v") and not arg.startswith("--") and "=" not in arg:
            value = arg[2:]  # -vHOST:/data
        if len(value) > 4 * launch.MAX_PATH_CHARS:
            continue  # no path, and no mount of one, is this long
        for each in dict.fromkeys((value, launch._volume_source(value), launch._mount_source(value))):
            each = os.path.expanduser(each.strip()) if each.startswith("~") else each.strip()
            if each and len(each) <= launch.MAX_PATH_CHARS and home.is_absolute(each):
                found.append(each)
    return found


def server_reaches(server_args: list[str], index: FolderIndex) -> list[str]:
    """What doctor says when a server's path arguments are folders that hold control files (empty when none)."""
    lines = []
    for value in _path_arguments(server_args):
        held = index.inside(value)
        if not held:
            continue
        names = ", ".join(found.shown() for found in held[:MAX_SHOWN])
        more = f" and {len(held) - MAX_SHOWN} more" if len(held) > MAX_SHOWN else ""
        lines.append(f"the server is given the folder {printable(value, limit=300)}, which holds {names}{more}: if "
                     "the server can write there, the agent can change them through it, and so switch the "
                     "protection off. Give it a narrower folder, or make sure its policy denies them (see Control "
                     "plane)")
        if len(lines) >= MAX_SHOWN:
            break
    return lines


# ---- what a policy lets the agent write -------------------------------------------------------------

class Budget:
    """How many policy evaluations the checks may still make (MAX_DRY_RUNS); `exceeded` once one was refused."""

    def __init__(self, limit: int | None = None) -> None:
        self.left = MAX_DRY_RUNS if limit is None else limit
        self.exceeded = False

    def take(self) -> bool:
        if self.left <= 0:
            self.exceeded = True
            return False
        self.left -= 1
        return True


def _target(found: ControlFile) -> str:
    """The path a write call would name: the file itself, or a file inside a folder."""
    return os.path.join(found.path, "x.json") if found.folder else found.path


def writable_by(policy: Policy, path: str, budget: Budget | None = None) -> list[str]:
    """The write calls (WRITE_CALLS) that `policy` would allow outright with `path` as the file they name."""
    allowed = []
    for tool, arguments in WRITE_CALLS:
        if budget is not None and not budget.take():
            break
        try:
            verdict = policy.evaluate(tool, {name: path for name in arguments})
        except (ValueError, TypeError, RecursionError):  # cannot tell: say so as if it were allowed
            allowed.append(f"{tool} (could not be checked)")
            continue
        if verdict.action == "allow":
            allowed.append(tool)
    return allowed


def writable_warning(policy: Policy, path: str | Path, what: str) -> str | None:
    """For wrap and hook install: why the policy should deny the file they just edited, or None when it does.

    An agent that may write a client's configuration or Claude Code's
    settings can take agent-sentinel out of it, for this and every later session.
    """
    tools = writable_by(policy, str(path))
    if not tools:
        return None
    rules = deny_rules(tools, [str(path)])
    return (f"the policy would let the agent write {what} {printable(str(path), limit=300)} ({', '.join(tools)} "
            "allowed): a hijacked agent could take agent-sentinel out of it, for this session and every later one. "
            "Deny it in the policy's deny_args, with an entry for each argument that names a file: "
            f"{printable(rules, limit=2500)}")


def _file_arguments(tools: Iterable[str]) -> list[str]:
    """The arguments by which the write calls named in `tools` name their file, each once."""
    tools = list(tools)
    return list(dict.fromkeys(argument for tool, arguments in WRITE_CALLS for argument in arguments
                              if tool in tools or f"{tool} (could not be checked)" in tools))


def deny_rules(tools: Iterable[str], roots: list[str]) -> str:
    """The deny_args entries that keep the write calls named in `tools` out of `roots`, as JSON to copy.

    A "type": "path" entry needs a named argument (the policy refuses "arg": "*" for it): one entry for each
    argument by which one of those write calls names its file.
    """
    return ", ".join(json.dumps({"arg": name, "type": "path", "roots": roots}) for name in _file_arguments(tools))


def deny_rule(tools: Iterable[str], roots: list[str]) -> str:
    """The same entries said once: the entry for the first argument, as JSON to copy, and the names of the
    other arguments that need one like it. Several roots under several names would otherwise fill a
    screen, or be cut short where they no longer are a rule."""
    names = _file_arguments(tools)
    if not names:
        return ""
    entry = printable(json.dumps({"arg": names[0], "type": "path", "roots": roots}), limit=4000)
    return entry + (f" (and the same entry for {', '.join(repr(name) for name in names[1:])})" if names[1:] else "")


def policy_writes(policy: Policy, files: list[ControlFile], budget: Budget) -> list[tuple[ControlFile, list[str]]]:
    """The control files a policy lets the agent write, with the calls that would be allowed."""
    found = []
    for control in files:
        tools = writable_by(policy, _target(control), budget)
        if tools:
            found.append((control, tools))
        if budget.exceeded:
            break
    return found


def _calls(tools: list[str]) -> str:
    """The write calls allowed, or "every write call" when that is all of WRITE_CALLS."""
    return "every write call" if len(tools) == len(WRITE_CALLS) and all(
        tool == call[0] for tool, call in zip(tools, WRITE_CALLS)) else ", ".join(tools)


def roots_holding(policy: Policy, files: list[ControlFile], budget: Budget) -> list[tuple[str, str, list[ControlFile]]]:
    """(rule, argument, files) for each allow_args path entry whose roots hold control files."""
    found = []
    for rule in policy.tools:
        for entry in rule.allow_args:
            if not isinstance(entry.matcher, PathMatcher):
                continue
            held = []
            for control in files:
                if not budget.take():
                    break
                try:
                    if entry.matcher.accepts(_target(control)):
                        held.append(control)
                except (ValueError, TypeError, RecursionError):
                    continue
            if held:
                found.append((rule.name, entry.arg, held))
    return found


def installation_roots(policy: Policy, files: Iterable[ControlFile],
                       budget: Budget) -> list[tuple[str, str, list[ControlFile]]]:
    """(rule, argument, parts) for each allow_args path entry of a write call (WRITE_CALLS) whose roots hold a
    part of the installation that the policy does not refuse that call to write.

    Unlike roots_holding, a tool that only reads is left out: installed code is published, and reading it
    is no way round anything. And a part the call may not write after all - a deny_args entry refuses it,
    as the templates' rule refuses the package - is left out too, since the root then gives nothing away.
    """
    calls = dict(WRITE_CALLS)
    files = list(files)
    found = []
    for rule in policy.tools:
        arguments = calls.get(rule.name)
        if arguments is None:
            continue
        for entry in rule.allow_args:
            if not isinstance(entry.matcher, PathMatcher):
                continue
            held = []
            for control in files:
                for target in control.targets or (_target(control),):
                    if not budget.take():
                        break
                    try:
                        if entry.matcher.accepts(target) and policy.evaluate(
                                rule.name, {name: target for name in arguments}).action != "block":
                            held.append(control)
                            break
                    except (ValueError, TypeError, RecursionError):
                        continue
            if held:
                found.append((rule.name, entry.arg, held))
    return found


def policy_lines(label: str, policy: Policy, files: list[ControlFile], budget: Budget,
                 installation: Iterable[ControlFile] = (),
                 writable: Callable[[ControlFile], bool] | None = None) -> list[str]:
    """What doctor says about one policy and the control files: writes it allows, and roots that hold them.

    `installation`: the files of the running installation (installation_files), which the same two checks
    take in: the writes only where `writable` says the account can really write (account_can_change), and
    the roots only for the write calls (installation_roots).
    """
    lines = []
    installation = list(installation)
    writes = policy_writes(policy, files, budget)
    if writes:
        named = "; ".join(f"{control.shown()}: {_calls(tools)}" for control, tools in writes[:MAX_SHOWN])
        more = f"; and {len(writes) - MAX_SHOWN} more" if len(writes) > MAX_SHOWN else ""
        lines.append(f"the policy {printable(label, limit=300)} would let the agent write agent-sentinel's own files "
                     f"({named}{more}), and so switch the protection off. Deny them in deny_args (the templates "
                     "deny any argument that names .agent-sentinel), or keep them where the policy denies")
    lines += installation_write_lines(label, policy, installation, budget, writable)
    for rule, argument, held in [*roots_holding(policy, files, budget),
                                 *installation_roots(policy, installation, budget)]:
        named = ", ".join(control.shown() for control in held[:MAX_SHOWN])
        more = f" and {len(held) - MAX_SHOWN} more" if len(held) > MAX_SHOWN else ""
        lines.append(f"the policy {printable(label, limit=300)}: tools.{printable(rule, limit=80)} allows argument "
                     f"{printable(argument, limit=80)!r} inside a root that holds {named}{more}. Narrow the root, "
                     "or deny those files in deny_args")
    return lines


# ---- permissions -------------------------------------------------------------------------------------

def permission_problem(mode: int, owned: bool, program: bool = False, by_root: bool = False) -> str | None:
    """Why other users can get at a file or folder with this mode, or None (POSIX).

    `program`: an approver program, which others may read and run, but not
    change. `by_root`: owned by the administrator (uid 0), who can change
    anything anyway: only what other users can change matters then (a
    system-wide policy or program must be readable by everyone).
    """
    if not owned and not by_root:
        return "is owned by another user, who can change it"
    if mode & 0o022:
        return "can be changed by other users"
    if not program and not by_root and mode & 0o044:
        return "can be read by other users"
    return None


def permission_lines(files: list[ControlFile], stat_of: Callable[[str], Any] = os.stat,
                     posix: bool = os.name == "posix", uid: int | None = None) -> list[str]:
    """POSIX: each existing control file or folder that other users can read or change, or that another user owns.

    One that root owns is trusted, as long as no other user can change it.
    """
    if not posix:
        return []
    if uid is None:
        uid = os.getuid() if hasattr(os, "getuid") else -1
    lines = []
    for control in files:
        try:
            found = stat_of(control.path)
        except (OSError, ValueError):
            continue  # not there (yet): nothing to say about its permissions
        folder = stat.S_ISDIR(found.st_mode)
        owned, by_root = found.st_uid == uid, found.st_uid == 0
        problem = permission_problem(found.st_mode, owned, program=control.what == "approver program",
                                     by_root=by_root)
        if problem is None:
            continue
        mode = f"(mode {stat.S_IMODE(found.st_mode):o})"
        # The path as a POSIX shell takes it as one word: a configuration may name a file with a space or "$(...)".
        quoted_path = printable(shlex.quote(control.path), limit=400)
        fix = "chmod 755" if control.what == "approver program" else ("chmod 700" if folder else "chmod 600")
        if by_root and not owned:
            lines.append(f"{control.shown()} {problem} {mode}. Let only root change it: sudo chmod go-w {quoted_path}")
        elif not owned:
            lines.append(f"{control.shown()} {problem} {mode}. Use one of your own instead, and make it yours alone "
                         f"({fix})")
        else:
            lines.append(f"{control.shown()} {problem} {mode}. Make it yours alone: {fix} {quoted_path}")
    return lines


def windows_home_lines(environ: Mapping[str, str] | None = None, platform: str | None = None) -> list[str]:
    """Windows: an AGENT_SENTINEL_HOME outside the user profile does not get the profile's private permissions."""
    environ = os.environ if environ is None else environ
    platform = platform or sys.platform
    chosen = environ.get(home.ENV_VAR, "")
    if platform != "win32" or not chosen or not home.is_absolute(chosen, platform):
        return []
    profile = home.user_folder(environ, platform)
    if profile is not None and inside_profile(chosen, str(profile), platform):
        return []
    return [f"{home.ENV_VAR} is {printable(chosen, limit=300)}, outside your user profile: a folder there takes the "
            "permissions of the folder above it (often any signed-in user may change it), not the profile's private "
            "ones. Keep it in your profile, or let only your account in (icacls)"]


def home_name_lines(environ: Mapping[str, str] | None = None) -> list[str]:
    """An AGENT_SENTINEL_HOME that is not a folder named .agent-sentinel: the templates do not protect it.

    The templates' rules deny any argument that names ".agent-sentinel", and
    their path rules name ~/.agent-sentinel. A home folder called anything
    else is outside both, so the policy must name it itself. (The rule
    suggested is by name, as the templates' own is: a "type": "path" entry
    cannot stand for every argument.)
    """
    environ = os.environ if environ is None else environ
    chosen = environ.get(home.ENV_VAR, "")
    if not chosen or not home.is_absolute(chosen):
        return []
    name = chosen.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if name.lower() == home.FOLDER_NAME:
        return []
    theirs = json.dumps({"arg": "*", "contains": home.FOLDER_NAME})
    said = (f"{home.ENV_VAR} is {printable(chosen, limit=300)}, a folder that is not named {home.FOLDER_NAME}: the "
            f"templates keep the agent's tools out of agent-sentinel's own files by that name (their rule is "
            f"{theirs}), so their rules do not cover this folder")
    if not name or name.endswith(":"):  # a drive or the root: no name to deny
        return [f"{said}. Name the folder {home.FOLDER_NAME} instead"]
    ours = json.dumps({"arg": "*", "contains": name})
    return [f"{said}. Add the same rule for this folder's name to the policy's deny_args: {printable(ours, limit=400)} "
            "(it refuses every argument that contains that text, so if the name is a common word, name the folder "
            f"{home.FOLDER_NAME} instead)"]


_LOCAL_DRIVE_PATH = re.compile(r"[A-Za-z]:[\\/]")


def inside_profile(chosen: str, profile: str, platform: str | None = None) -> bool:
    """Whether a folder is in the user profile, by the path rules of `platform` (this machine's by default).

    On Windows itself, as the system resolves both paths: a short (8.3)
    spelling of the profile (C:\\Users\\JOHNSM~1\\...) is inside it, and a
    junction or link from the profile to a folder elsewhere is not. Only
    paths on a local drive are resolved (a network path never is), and only
    when the platform judged is the one this is running on: a Windows path
    cannot be resolved from another system, where it is read as text alone.
    """
    platform = platform or sys.platform
    if (platform == sys.platform == "win32" and _LOCAL_DRIVE_PATH.match(chosen)
            and _LOCAL_DRIVE_PATH.match(profile)):
        try:
            return clients.inside_folder(os.path.realpath(chosen), os.path.realpath(profile))
        except (OSError, ValueError):
            pass
    return clients.inside_folder(chosen, profile, clients.path_rules(platform))


# ---- the installation agent-sentinel runs from ------------------------------------------------------------

@dataclass(frozen=True)
class Installation:
    """Where the running agent-sentinel is installed, in the real paths of this process.

    `packages_folder` is "" for a development or editable install: the package is then a folder of a
    checkout and not an entry of a site-packages (or dist-packages) folder, which is the name the
    templates' rule and the command reader know agent-sentinel's own code by.
    """

    package: str  # the folder of the agent_sentinel package
    packages_folder: str = ""  # the site-packages folder that holds it
    startup_files: tuple[str, ...] = ()  # what Python runs at every start from that folder, as found in it
    startup_names: tuple[str, ...] = ()  # and what a write could ADD there to the same end, one name of each kind
    environment_files: tuple[str, ...] = ()  # a virtual environment's pyvenv.cfg, which says where its Python is
    library: tuple[str, ...] = ()  # the folders of the standard library
    interpreter: tuple[str, ...] = ()  # the folders of the Python program itself
    prefixes: tuple[str, ...] = ()  # the folders of the Python installation (sys.prefix, sys.base_prefix)
    platform: str = ""  # whose path rules the paths follow ("" for this machine's)


# The site-packages folder (dist-packages on Debian) whose start-up files Python runs: the name the command
# reader's declaration gives it, and so the one whose modules and endings are asked of that declaration.
_STARTUP_FOLDER = "site-packages"


def startup_names(own: str = "") -> tuple[str, ...]:
    """One name of each kind that Python runs at every start from a folder it reads start-up files from, as
    the command reader's declaration names them (commands.installed_code_names): a "*.pth" file, a "*.start"
    file and the start-up modules ("sitecustomize.py", "usercustomize.py"), without the package `own`."""
    modules, endings = commands.installed_code_names(_STARTUP_FOLDER) or ((), ())
    return (*(f"{module}.py" for module in modules if module != own), *(f"x{ending}" for ending in endings))


def installation_from(package: str, interpreter: Iterable[str | None] = (), prefixes: Iterable[str | None] = (),
                      library: Iterable[str | None] = (), platform: str | None = None,
                      names_in: Callable[[str], list[str]] = os.listdir,
                      is_file: Callable[[str], bool] = os.path.isfile) -> Installation:
    """The installation that a package folder, the folders of the interpreter's programs, its prefixes and
    its library folders describe, by the path rules of `platform` (this machine's by default).

    Which folder names hold installed code, and which entries of one Python runs at start-up, is asked of
    the command reader's one declaration (commands.installed_code_names, commands.is_installed_code), so
    that doctor, the templates' rule and the reader cannot come to name different things.
    """
    rules = clients.path_rules(platform)
    parent = rules.dirname(package)
    own = rules.basename(package).lower()
    folder_name = rules.basename(parent)
    names = commands.installed_code_names(folder_name)
    packages_folder, found, could_add = "", [], []
    if names is not None and own in names[0]:  # the package is one of the modules that folder's entries name
        packages_folder = parent
        try:
            listed = sorted(names_in(parent))
        except (OSError, ValueError):  # it cannot be listed: the names a write could add are tried all the same
            listed = []
        found = [rules.join(parent, name) for name in listed if commands.is_installed_code(folder_name, name, own)]
        could_add = [rules.join(parent, name) for name in startup_names(own)]
    interpreter = _distinct(interpreter, rules)
    prefixes = _distinct(prefixes, rules)
    # Python reads a pyvenv.cfg beside its program or one folder up, which is the environment's prefix.
    environment = [rules.join(folder, "pyvenv.cfg") for folder in _distinct((*prefixes, *interpreter), rules)]
    return Installation(
        package=package, packages_folder=packages_folder, startup_files=tuple(found[:MAX_STARTUP_FILES]),
        startup_names=tuple(could_add), environment_files=tuple(path for path in environment if is_file(path)),
        library=_distinct(library, rules), interpreter=interpreter, prefixes=prefixes, platform=platform or "")


def _distinct(paths: Iterable[str | None], rules: Any) -> tuple[str, ...]:
    """The paths that are set, each once, as the system compares them."""
    seen: dict[str, str] = {}
    for path in paths:
        if path and isinstance(path, str):
            seen.setdefault(rules.normcase(rules.normpath(path)), path)
    return tuple(seen.values())


def running_installation() -> Installation:
    """The installation this very process runs from, by the standard library alone.

    The package folder is this module's own; the standard library and the interpreter are where sysconfig
    and sys say they are (the base installation's too, when this is a virtual environment). A path that
    cannot be worked out is left out: there is then nothing of it to check.
    """
    import sysconfig

    library: list[str | None] = []
    for name in ("stdlib", "platstdlib"):
        try:
            library.append(sysconfig.get_path(name))
        except (KeyError, OSError, ValueError):
            continue
    programs = (sys.executable, getattr(sys, "_base_executable", None))
    interpreter = [os.path.dirname(program) for program in programs if program and isinstance(program, str)]
    interpreter.append(sysconfig.get_config_var("BINDIR"))
    return installation_from(os.path.dirname(os.path.abspath(__file__)), interpreter,
                             (sys.prefix, sys.base_prefix), library)


def installation_files(found: Installation, platform: str | None = None) -> list[ControlFile]:
    """The installation as control files: what a server or a root may hold, and what a write call may name."""
    platform = platform or found.platform or None
    rules = clients.path_rules(platform)
    whose = "the running installation"
    files = [ControlFile("agent-sentinel package folder", found.package, whose, folder=True,
                         targets=(rules.join(found.package, "policy.py"),))]
    if found.packages_folder:
        # Only what Python runs from this folder is tried, never "any file in it": the other packages there
        # are a developer's to patch, and the templates' rule leaves them alone.
        tried = tuple(dict.fromkeys((*found.startup_files, *found.startup_names)))
        files.append(ControlFile("folder Python runs start-up files from", found.packages_folder, whose,
                                 folder=True, targets=tried))
    files += [ControlFile("virtual environment's pyvenv.cfg", path, whose) for path in found.environment_files]
    # The folder of the installation holds its library and its program. On Windows Python also runs start-up
    # files from that folder itself (site.getsitepackages() names it beside Lib\site-packages), and no name
    # of the templates' rule can tell that folder: a virtual environment's own, a conda folder, Python313.
    windows = (platform or sys.platform) == "win32"
    own = rules.basename(found.package).lower()
    for folder in found.prefixes:
        tried = (rules.join(folder, "x.json"), *(rules.join(folder, name) for name in startup_names(own)))
        files.append(ControlFile("folder of the Python installation", folder, whose, folder=True,
                                 targets=tried if windows else ()))
    # The package may be installed INTO the library folder's tree (a "site-packages" below "Lib"), which is
    # then already named above: the library is tried by a file of its own.
    files += [ControlFile("standard library", folder, whose, folder=True, targets=(rules.join(folder, "os.py"),))
              for folder in found.library]
    files += [ControlFile("folder of the Python that runs agent-sentinel", folder, whose, folder=True)
              for folder in found.interpreter]
    return files


def can_write(path: str) -> bool:
    """Whether the account this runs as may change a file, or add to and replace what a folder holds.

    The system is asked and nothing is written: os.access, and on Windows, where that answers by the
    read-only flag alone, a handle with the right to write is opened and closed again. What is not there
    cannot be changed. An answer the system does not give counts as yes, so that doctor says too much
    rather than too little.
    """
    if not os.path.lexists(path):
        return False
    if sys.platform == "win32":
        return _windows_can_write(path)
    try:
        return os.access(path, os.W_OK | os.X_OK if os.path.isdir(path) else os.W_OK)
    except (OSError, ValueError):
        return True


# CreateFileW: the right to write data (to add a file, for a folder), shared with every other use of the
# file, opening only what exists, and FILE_FLAG_BACKUP_SEMANTICS, without which a folder cannot be opened.
_FILE_WRITE_DATA, _SHARE_ALL, _OPEN_EXISTING, _BACKUP_SEMANTICS = 0x0002, 0x0007, 3, 0x02000000
_ACCESS_DENIED, _WRITE_PROTECTED = 5, 19


def _windows_can_write(path: str) -> bool:
    """Windows: whether a handle with the right to write can be opened on a file or a folder.

    Opening and closing a handle changes nothing: no byte is written, and nothing is created or cut
    short. Access lists, a read-only file and a read-only volume all answer here, which os.access does
    not ask. A file that another program holds open exclusively counts as "can": the folder it is in is
    asked as well, and says whether the file could be replaced.
    """
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                         wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel32.CreateFileW(path, _FILE_WRITE_DATA, _SHARE_ALL, None, _OPEN_EXISTING, _BACKUP_SEMANTICS, None)
        if handle is None or handle == ctypes.c_void_p(-1).value:
            return ctypes.get_last_error() not in (_ACCESS_DENIED, _WRITE_PROTECTED)
        kernel32.CloseHandle(handle)
    except (AttributeError, OSError, ValueError):
        pass
    return True


def account_can_change(control: ControlFile) -> bool:
    """Whether the account doctor runs as can change a part of the installation: the file or folder itself,
    one of the files in it that a write would name, or, for a file, the folder it would be replaced in."""
    paths = [control.path, *control.targets]
    if not control.folder:
        paths.append(os.path.dirname(control.path))
    return any(can_write(path) for path in paths)


def installation_writes(policy: Policy, files: Iterable[ControlFile], budget: Budget,
                        writable: Callable[[ControlFile], bool] | None = None,
                        ) -> list[tuple[ControlFile, list[str]]]:
    """The parts of the installation that a policy lets a write call name AND this account can change,
    with the calls that would be allowed.

    Both must hold for a finding. A policy says nothing of a file the system keeps the agent's account out
    of, which is what an installation owned by root or an administrator is for; and a file the account can
    change is safe from a write tool only while the policy refuses the call.
    """
    writable = account_can_change if writable is None else writable
    found = []
    for control in files:
        allowed: dict[str, None] = {}
        for target in control.targets or (_target(control),):
            allowed.update(dict.fromkeys(writable_by(policy, target, budget)))
            if budget.exceeded:
                break
        if allowed and writable(control):
            found.append((control, [tool for tool, _ in WRITE_CALLS if tool in allowed]
                          + [tool for tool in allowed if tool.endswith("(could not be checked)")]))
        if budget.exceeded:
            break
    return found


def installation_write_lines(label: str, policy: Policy, files: Iterable[ControlFile], budget: Budget,
                             writable: Callable[[ControlFile], bool] | None = None) -> list[str]:
    """What doctor says when a policy lets a write tool change the installation (empty when it does not)."""
    writes = installation_writes(policy, files, budget, writable)
    if not writes:
        return []
    named = "; ".join(f"{control.shown()}: {_calls(tools)}" for control, tools in writes[:MAX_SHOWN])
    more = f"; and {len(writes) - MAX_SHOWN} more" if len(writes) > MAX_SHOWN else ""
    tools = dict.fromkeys(tool for _, allowed in writes for tool in allowed)
    # A root that lies inside another says nothing more: site-packages is below the library on Windows.
    places = [control.path for control, _ in writes]
    roots = [place for place in places if not any(
        other != place and clients.inside_folder(place, other) for other in places)]
    rule = deny_rule(tools, roots)
    return [f"the policy {printable(label, limit=300)} would let the agent write the installation agent-sentinel "
            f"runs from, in places your account can change ({named}{more}): a hijacked agent could rewrite the "
            "firewall, or have every later start of it run other code first. The templates refuse a write to the "
            "installed package and to the start-up files beside it (agent-sentinel init --template NAME writes a "
            "policy with that rule); no rule of theirs names the rest of a Python installation, or a development "
            f"install. Deny these places in the deny_args of each tool that writes: {rule}. Or install "
            "agent-sentinel where your account cannot write (see \"A hardened install\" in the README)"]


def development_install_lines(found: Installation) -> list[str]:
    """A development or editable install: the package folder is not inside a site-packages folder.

    The templates' rule names agent-sentinel's own code by that folder (templates.OWN_INSTALL_PATTERN),
    and the command reader tells a shell command that writes there in the same way. A checkout is outside
    both, as it must be: a contributor's write tools edit one all day. So when a checkout is what RUNS,
    nothing covers it but a rule that names the folder itself, which only the operator can write.
    """
    if found.packages_folder:
        return []
    rule = deny_rule([tool for tool, _ in WRITE_CALLS], [found.package])
    return [f"agent-sentinel runs from {printable(found.package, limit=300)}, which is not inside a site-packages "
            "folder: a development or editable install. The templates keep an agent's write tools out of "
            "agent-sentinel's own code by that folder's name, and the command reader tells a shell command that "
            "writes there in the same way, so neither covers this folder. Add a deny rule for it to the "
            f"deny_args of each tool that writes: {rule}. A shell command that writes there is still not "
            "recognised, so to rely on agent-sentinel, run it from an installation the agent's tools cannot reach "
            "(see \"A hardened install\" in the README)"]


def _others_can_change(found: Any, uid: int, gid: int) -> str | None:
    """Why other users can change a file or folder of the installation with this stat result, or None (POSIX).

    Reading it is no finding: installed code is published. A folder with the sticky bit set (/tmp) lets
    no one but the owner rename what is in it, so it is not one either. Group write counts where the
    group is not this account's own: where every user has a group to themselves, their folders are
    made group-writable by default, and that says nothing.
    """
    if found.st_uid not in (uid, 0):
        return "is owned by another user, who can change it"
    mode = found.st_mode
    if stat.S_ISDIR(mode) and mode & stat.S_ISVTX:
        return None
    if mode & 0o002 or (mode & 0o020 and found.st_gid != gid):
        return "can be changed by other users"
    return None


def installation_permission_lines(files: Iterable[ControlFile], stat_of: Callable[[str], Any] = os.stat,
                                  posix: bool = os.name == "posix", uid: int | None = None,
                                  gid: int | None = None) -> list[str]:
    """POSIX: each part of the installation, and each folder above it, that other users can change.

    A folder above counts as the part itself does: whoever can change it can move the folder below aside
    and put another in its place. Each folder is said once, at most MAX_SHOWN lines in all.
    """
    if not posix:
        return []
    if uid is None:
        uid = os.getuid() if hasattr(os, "getuid") else -1
    if gid is None:
        gid = os.getgid() if hasattr(os, "getgid") else -1
    lines: list[str] = []
    seen: set[str] = set()
    for control in files:
        path = control.path
        for depth in range(MAX_FOLDER_DEPTH):
            if path in seen:
                break
            seen.add(path)
            try:
                found = stat_of(path)
            except (OSError, ValueError):
                found = None  # not there: nothing to say about its permissions, but its folders are looked at
            problem = None if found is None else _others_can_change(found, uid, gid)
            if problem is not None:
                mode = f"(mode {stat.S_IMODE(found.st_mode):o})"
                what = control.shown() if depth == 0 else (f"the folder {printable(path, limit=300)}, which holds "
                                                           f"{control.shown()},")
                fix = "sudo chmod go-w" if found.st_uid == 0 and uid != 0 else "chmod go-w"
                if found.st_uid not in (uid, 0):
                    advice = "Install agent-sentinel in a folder of your own, or of root"
                else:
                    advice = f"Let only its owner change it: {fix} {printable(shlex.quote(path), limit=400)}"
                lines.append(f"{what} {problem} {mode}: whoever can write there can replace the code agent-sentinel "
                             f"runs. {advice}")
                if len(lines) >= MAX_SHOWN:
                    return lines
            parent = posixpath.dirname(path)
            if parent == path:
                break
            path = parent
    return lines


# ---- the files themselves --------------------------------------------------------------------------------

def home_files(folder: Path) -> list[ControlFile]:
    """The control files of the agent-sentinel home folder (whether they exist or not)."""
    whose = "agent-sentinel home folder"
    return [
        ControlFile("home folder", str(folder), whose, folder=True),
        ControlFile("policy", str(home.policy_file(folder)), whose),
        ControlFile("pins folder", str(home.pins_folder(folder)), whose, folder=True),
        ControlFile("hook state folder", str(home.hook_state_folder(folder)), whose, folder=True),
        # The flow marks of the proxies' session groups (proxy --session-group): one who can write them can
        # clear the marks every proxy of a group decides by.
        ControlFile("session groups folder", str(home.sessions_folder(folder)), whose, folder=True),
        ControlFile("backups folder", str(folder / config_file.BACKUPS_FOLDER), whose, folder=True),
    ]


@dataclass
class SettingsFile:
    """One Claude Code settings file: its document, or why it cannot be read."""

    path: Path
    scope: str  # "user" or "project"
    document: dict[str, Any] | None = None
    error: str | None = None


def claude_settings(environ: Mapping[str, str] | None = None, cwd: str | Path | None = None) -> list[SettingsFile]:
    """Claude Code's settings files that exist: the user's and the project's (in `cwd`).

    The user's is settings.json in the folder home.claude_config_folder names: ~/.claude, or the folder
    CLAUDE_CONFIG_DIR names when that is set, which is where the hook looks for it too. A file that
    cannot be read with certainty is in the list all the same, with why (`error`): Claude Code may read
    what this strict reader refuses, so the checks count it as a file whose settings are not known.
    """
    environ = os.environ if environ is None else environ
    user = home.claude_config_folder(environ)
    project = Path(cwd if cwd is not None else os.getcwd())
    candidates = [(user / name, "user") for name in USER_SETTINGS] if user is not None else []
    candidates += [(project / name, "project") for name in PROJECT_SETTINGS]
    found, seen = [], set()
    for path, scope in candidates:
        key = path_key(str(path))
        if key in seen:
            continue
        try:
            if not path.is_file():
                continue
        except (OSError, ValueError) as exc:  # it is there, and the system will not say what it is
            seen.add(key)
            found.append(SettingsFile(path, scope, error=printable(getattr(exc, "strerror", None) or exc, limit=300)))
            continue
        seen.add(key)
        try:
            document = read_config(path).document
        except ConfigError as exc:
            found.append(SettingsFile(path, scope, error=printable(str(exc).splitlines()[0], limit=300)))
            continue
        found.append(SettingsFile(path, scope, document if isinstance(document, dict) else None,
                                  None if isinstance(document, dict) else "not a JSON object"))
    return found


def claude_state(environ: Mapping[str, str] | None = None) -> SettingsFile | None:
    """Claude Code's own state file, ~/.claude.json, read only (None when there is none).

    It holds the servers `claude mcp add` writes for the user ("mcpServers")
    and for each project (projects[PATH].mcpServers), and the switches that
    let a project's .mcp.json servers in. It can be large (it keeps per-project
    history), so it may be up to MAX_CLAUDE_STATE_BYTES.
    """
    user = home.user_folder(os.environ if environ is None else environ)
    if user is None:
        return None
    path = user / CLAUDE_STATE
    if not path.is_file():
        return None
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_CLAUDE_STATE_BYTES + 1)
        if len(raw) > MAX_CLAUDE_STATE_BYTES:
            return SettingsFile(path, "user", error=f"it is larger than {MAX_CLAUDE_STATE_BYTES} bytes")
        document = jsonutil.loads(raw.decode("utf-8-sig"))
    except OSError as exc:
        return SettingsFile(path, "user", error=printable(exc.strerror or exc, limit=300))
    except UnicodeDecodeError:
        return SettingsFile(path, "user", error="it is not UTF-8 text")
    except (ValueError, RecursionError):  # what it says may quote the file, which can hold tokens
        return SettingsFile(path, "user", error="it is not strict JSON")
    if not isinstance(document, dict):
        return SettingsFile(path, "user", error="not a JSON object")
    return SettingsFile(path, "user", document)


def hook_paths(settings: Iterable[SettingsFile | ManagedSource]) -> list[tuple[str, str]]:
    """(what, path) of each --policy, --audit, --audit-key-file and --state-dir that agent-sentinel's Claude Code
    hooks are given, in the settings files and the managed sources named."""
    options = {"--policy": "hook policy", "--audit": "hook audit log", "--audit-key-file": "hook audit key file",
               "--state-dir": "hook state folder"}
    found = []
    for settings_file in settings:
        for _, handler in our_hook_entries(settings_file.document)[0]:
            words = _handler_words(handler)
            for index, word in enumerate(words):
                name, equals, value = word.partition("=")  # --policy PATH, or --policy=PATH
                if name not in options:
                    continue
                path = value if equals else (words[index + 1] if index + 1 < len(words) else "")
                if path:
                    found.append((options[name], os.path.expanduser(path)))
            if len(found) > MAX_CONTROL_FILES:
                return found
    return found


def _handler_words(handler: dict[str, Any]) -> list[str]:
    """A hook handler's words: its "args" (as hook install writes it), or its "command" text split into words."""
    args = handler.get("args")
    if isinstance(args, list):
        return [word for word in args if isinstance(word, str)]
    return launch.shell_words(handler["command"][:MAX_HOOK_COMMAND_CHARS])


# ---- what can switch Claude Code's hooks off, or decide a call before them ---------------------------------
#
# Claude Code runs agent-sentinel's hooks only while its settings say so, and after its mods unless the
# hooks are in managed settings. Everything below is read from files, the registry and the environment
# (Claude Code's pages on hooks, settings, managed settings and mods, as read on 2026-12-02); no program
# is started, so what only a running Claude Code knows - its version, how the user signed in, settings
# its server manages, a --settings file on its command line - is said to be unknown, never guessed.

# Where Claude Code reads managed settings, by system.
MANAGED_FOLDERS = {"win32": "C:\\Program Files\\ClaudeCode", "darwin": "/Library/Application Support/ClaudeCode",
                   "linux": "/etc/claude-code"}
MANAGED_SETTINGS_FILE = "managed-settings.json"
MANAGED_DROP_IN_FOLDER = "managed-settings.d"
MANAGED_MCP_FILE = "managed-mcp.json"
# Windows: the policy key of each hive, and the value that holds the settings as JSON text.
MANAGED_REGISTRY_KEY = "SOFTWARE\\Policies\\ClaudeCode"
MANAGED_REGISTRY_VALUE = "Settings"
# macOS: the managed preferences domain, as a file below the folder the system keeps them in.
MANAGED_PREFERENCES_FOLDER = "/Library/Managed Preferences"
MANAGED_PREFERENCES_DOMAIN = "com.anthropic.claudecode"
# Which managed source Claude Code reads first: device management (the registry's machine hive, managed
# preferences), then the files, then the registry hive of the account itself, which the account can change.
TIER_DEVICE, TIER_FILE, TIER_USER = 1, 2, 3
# What a ManagedSource for macOS managed preferences is called. doctor finds their file and never reads it,
# on every run, so what it cannot tell of them is a warning with what to check by hand (_switch_lines).
MANAGED_PREFERENCES = "managed preferences"
MAX_DROP_IN_FILES = 64  # files of managed-settings.d that are read
MAX_FOLDER_ENTRIES = 10_000  # entries of a folder that are listed (managed-settings.d, dev-mods)
MAX_POLICY_VALUE_CHARS = config_file.MAX_CONFIG_BYTES  # of a registry policy's JSON text
MAX_HOOK_ENTRIES = 1000  # hook entries of one settings document that are looked at
MAX_PLUGINS = 1000  # enabled plugins of one settings file that are counted
# Where Claude Code loads a mod written during a session from: one folder per session, in the folder it keeps
# the user's settings in (home.claude_config_folder).
DEV_MODS = Path("dev-mods")
# The Claude Code versions that brought what the hooks rely on.
ON_FAILURE_SINCE = (2, 1, 295)  # "onFailure": "block"
MCP_SERVER_SINCE = (2, 1, 274)  # the event says where a tool's MCP server comes from (a rule's "sources")
# Hook events `hook install` writes that an older Claude Code does not know, and what runs unchecked without
# each. The versions `hook install` prints are these (cli_hook._print_header).
EVENT_SINCE = {"PreSkillShellCommand": (2, 1, 332)}
EVENT_UNCHECKED = {"PreSkillShellCommand": "shell commands that run while a skill or a command loads"}
# Variables that sign Claude Code in with a key or a token: a Team or Enterprise login does not count then.
SIGN_IN_VARIABLES = ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")
# What says that this Linux is the Windows Subsystem for Linux.
WSL_VARIABLES = ("WSL_DISTRO_NAME", "WSL_INTEROP")


@dataclass
class ManagedSource:
    """One place Claude Code reads managed settings from, that is there on this machine."""

    what: str  # "managed settings file", "registry policy", "managed preferences", ...
    where: str  # its path, or its registry key
    tier: int  # TIER_DEVICE, TIER_FILE or TIER_USER: the lowest that is there is read first
    document: dict[str, Any] | None = None  # its settings, when doctor could read them
    error: str | None = None  # why not
    settings: bool = True  # False for managed-mcp.json: it holds servers, and counts only as "managed"
    writable: bool = False  # the account doctor runs as can change it
    system: str = ""  # "win32", "darwin" or "linux": whose place it is

    def shown(self) -> str:
        return f"the {self.what} {printable(self.where, limit=300)}"


def managed_platform(platform: str | None = None) -> str:
    """Which of MANAGED_FOLDERS a platform reads: Windows, macOS, or (for every other system) Linux."""
    platform = platform or sys.platform
    return platform if platform in ("win32", "darwin") else "linux"


def managed_location(path: str) -> str | None:
    """The managed-settings folder of Windows, macOS or Linux that `path` is in, or None.

    By the text of the path and each system's own path rules: nothing is looked at, and the answer is the
    same on every system. For `hook install --managed`, which never writes into such a folder. The macOS
    folder is compared without regard to capitals, as the usual file system there compares names. The
    other texts a system opens as the same folder count too (_spellings).
    """
    for platform, folder in MANAGED_FOLDERS.items():
        rules = clients.path_rules(platform)
        for spelling in _spellings(path, platform):
            if not spelling or not home.is_absolute(spelling, platform):
                continue
            written = (spelling.lower(), folder.lower()) if platform == "darwin" else (spelling, folder)
            if clients.inside_folder(*written, rules):
                return folder
    return None


# A prefix that makes Windows take the rest of a path as it is written: \\?\C:\..., \\.\C:\..., \??\C:\...
_DEVICE_PREFIX = re.compile(r"(?:[\\/]{2}[?.]|[\\/]\?\?)[\\/]")
# How another system on the same machine names a Windows drive: /mnt/c/ (WSL), /cygdrive/c/, /c/ (Git Bash).
_DRIVE_MOUNT = re.compile(r"/(?:mnt/|cygdrive/)?([A-Za-z])/")
# macOS shows its data volume, which holds /Library, under this folder as well.
_MACOS_DATA_VOLUME = "/System/Volumes/Data"


def is_device_path(path: str) -> bool:
    """Whether a path begins as a Windows network or device path does: \\\\server\\share, \\\\?\\, \\\\.\\, \\??\\."""
    return path.startswith(("\\\\", "//")) or _DEVICE_PREFIX.match(path) is not None


def _spellings(path: str, platform: str) -> list[str]:
    """A path, and the other texts that `platform` (or another system that shows its drives) opens as the
    same file: for Windows the path after a device prefix or as WSL names the drive, each also without
    the dots, spaces and stream names Windows drops from the end of a part; for macOS the path below the
    data volume. Text alone, and one pass over it."""
    if platform == "win32":
        found = [path]
        mount, device = _DRIVE_MOUNT.match(path), _DEVICE_PREFIX.match(path)
        if mount is not None:
            found.append(f"{mount.group(1)}:\\{path[mount.end():]}")
        elif device is not None:
            found.append(path[device.end():])
        return [*found, *(_as_windows_opens(each) for each in found)]
    if platform == "darwin" and path.lower().startswith(_MACOS_DATA_VOLUME.lower() + "/"):
        return [path, path[len(_MACOS_DATA_VOLUME):]]
    return [path]


def _as_windows_opens(path: str) -> str:
    """A Windows path with each part as Windows opens it: without a stream after its name ("name::$DATA",
    "folder::$INDEX_ALLOCATION") and without the dots and spaces the name ends in."""
    drive, rest = clients.path_rules("win32").splitdrive(path)
    parts = [part if part in (".", "..") else part.split(":", 1)[0].rstrip(" .") for part in re.split(r"[\\/]", rest)]
    return drive + "\\".join(parts)


def claude_code_present(environ: Mapping[str, str] | None = None, cwd: str | Path | None = None) -> bool:
    """Whether Claude Code has been used by this account or in this project: a .claude folder in either.

    Without one there are no hooks to ask about, and doctor leaves the system's managed settings alone.
    The account's folder is the one home.claude_config_folder names (CLAUDE_CONFIG_DIR, when that is set).
    """
    user = home.claude_config_folder(os.environ if environ is None else environ)
    folders = [Path(cwd if cwd is not None else os.getcwd()) / home.CLAUDE_FOLDER_NAME]
    if user is not None:
        folders.append(user)
    return any(folder.is_dir() for folder in folders)


def managed_sources(platform: str | None = None, folder: str | None = None,
                    registry: Callable[[str], tuple[bool, Any]] | None = None, preferences: str | None = None,
                    user: str | None = None, writable: Callable[[str], bool] | None = None) -> list[ManagedSource]:
    """The managed sources that are there, in the order Claude Code reads them. Read-only.

    `folder`, `registry` (hive -> (whether the policy value is there, the value)), `preferences` and
    `writable` stand in for the system's own in tests; `user` is the account's name, for its managed
    preferences on macOS. Settings that Claude Code's server manages are not on this machine to be found.
    """
    system = managed_platform(platform)
    writable = can_write if writable is None else writable
    found: list[ManagedSource] = []
    if system == "win32":
        found += _registry_source("HKLM", TIER_DEVICE, registry or read_registry_policy)
    if system == "darwin":
        found += _preference_sources(preferences or MANAGED_PREFERENCES_FOLDER, user)
    found += _managed_files(folder or MANAGED_FOLDERS[system], writable)
    if system == "win32":
        found += _registry_source("HKCU", TIER_USER, registry or read_registry_policy)
    for source in found:
        source.system = system
    return found


def _managed_files(folder: str, writable: Callable[[str], bool]) -> list[ManagedSource]:
    """The managed settings file, the files of the drop-in folder beside it, and the managed MCP file."""
    found = []
    main = os.path.join(folder, MANAGED_SETTINGS_FILE)
    if os.path.isfile(main):
        found.append(_file_source("managed settings file", main, folder, writable))
    drop_in = os.path.join(folder, MANAGED_DROP_IN_FOLDER)
    names, _ = _listed(drop_in, lambda entry: entry.name.lower().endswith(".json") and entry.is_file())
    for name in names[:MAX_DROP_IN_FILES]:
        found.append(_file_source("managed settings drop-in file", os.path.join(drop_in, name), drop_in, writable))
    if len(names) > MAX_DROP_IN_FILES:
        found.append(ManagedSource("managed settings drop-in folder", drop_in, TIER_FILE,
                                   error=f"it holds more files than doctor reads ({MAX_DROP_IN_FILES})",
                                   writable=writable(drop_in)))
    servers = os.path.join(folder, MANAGED_MCP_FILE)
    if os.path.isfile(servers):
        found.append(ManagedSource("managed MCP file", servers, TIER_FILE, settings=False,
                                   writable=writable(servers) or writable(folder)))
    return found


def _listed(folder: str, wanted: Callable[[Any], bool]) -> tuple[list[str], str | None]:
    """The sorted names of the entries of a folder that `wanted` takes, of its first MAX_FOLDER_ENTRIES; and
    why it could not be listed (None when it could, or is not there)."""
    names = []
    try:
        with os.scandir(folder) as entries:
            for count, entry in enumerate(entries):
                if count >= MAX_FOLDER_ENTRIES:
                    break
                try:
                    if wanted(entry):
                        names.append(entry.name)
                except OSError:
                    continue
    except (FileNotFoundError, NotADirectoryError):
        return [], None
    except (OSError, ValueError) as exc:
        return [], printable(getattr(exc, "strerror", None) or exc, limit=200)
    return sorted(names), None


def _file_source(what: str, path: str, folder: str, writable: Callable[[str], bool]) -> ManagedSource:
    """A managed settings file, read as strictly as any settings file; whoever can change its folder can
    replace it."""
    source = ManagedSource(what, path, TIER_FILE, writable=writable(path) or writable(folder))
    try:
        source.document = read_config(Path(path)).document
    except ConfigError as exc:
        source.error = printable(str(exc).splitlines()[0], limit=300)
    return source


def read_registry_policy(hive: str) -> tuple[bool, Any]:
    """Windows: whether the policy key of a hive ("HKLM" or "HKCU") has the settings value, and that value.

    Only read, with the rights every account has. A key or a value that is not there is no policy; one
    that is there and cannot be read is a policy doctor knows nothing about (True, None).
    """
    try:
        import winreg
    except ImportError:
        return False, None
    root = winreg.HKEY_LOCAL_MACHINE if hive == "HKLM" else winreg.HKEY_CURRENT_USER
    try:
        with winreg.OpenKey(root, MANAGED_REGISTRY_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, _ = winreg.QueryValueEx(key, MANAGED_REGISTRY_VALUE)
    except FileNotFoundError:
        return False, None
    except OSError:
        return True, None
    return True, value


def _registry_source(hive: str, tier: int, registry: Callable[[str], tuple[bool, Any]]) -> list[ManagedSource]:
    """The registry policy of one hive as a source, when it is there."""
    try:
        present, value = registry(hive)
    except (OSError, ValueError):
        present, value = True, None
    if not present:
        return []
    what = "registry policy" if tier == TIER_DEVICE else "registry policy of this account"
    source = ManagedSource(what, f"{hive}\\{MANAGED_REGISTRY_KEY} (value {MANAGED_REGISTRY_VALUE})", tier,
                           writable=tier == TIER_USER)
    if not isinstance(value, str):
        source.error = "its value cannot be read as text"
    elif len(value) > MAX_POLICY_VALUE_CHARS:
        source.error = f"its value is longer than {MAX_POLICY_VALUE_CHARS} characters"
    else:
        try:
            document = jsonutil.loads(value)
        except (ValueError, RecursionError):  # what the error says may quote the value
            document = None
        if isinstance(document, dict):
            source.document = document
        else:
            source.error = "its value is not a JSON object"
    return [source]


def _preference_sources(folder: str, user: str | None) -> list[ManagedSource]:
    """macOS: the managed preferences of the machine and of this account, when their files are there.

    They are found, never read: how the settings are laid out in one is not something doctor knows.
    """
    if user is None:
        user = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
    name = MANAGED_PREFERENCES_DOMAIN + ".plist"
    paths = [os.path.join(folder, name)]
    if user and user not in (".", "..") and not re.search(r"[\\/\x00]", user):
        paths.append(os.path.join(folder, user, name))
    return [ManagedSource(MANAGED_PREFERENCES, path, TIER_DEVICE,
                          error="doctor does not read managed preferences") for path in paths if os.path.isfile(path)]


def our_hook_entries(document: Any) -> tuple[list[tuple[str, dict[str, Any]]], bool]:
    """(event, handler) of each hook entry of a settings document that runs agent-sentinel, of its first
    MAX_HOOK_ENTRIES entries; and whether there were more than that."""
    found, more = _our_hook_groups(document)
    return [(event, handler) for event, _, handler in found], more


def _our_hook_groups(document: Any) -> tuple[list[tuple[str, dict[str, Any], dict[str, Any]]], bool]:
    """(event, matcher group, handler) of each such entry: the group says which calls the entry runs for."""
    from .cli_hook import is_our_handler  # here: cli_hook imports what imports cli_doctor, which imports this module

    found: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    seen = 0
    hooks = document.get("hooks") if isinstance(document, dict) else None
    for event, groups in (hooks.items() if isinstance(hooks, dict) else ()):
        for group in (groups if isinstance(groups, list) else ()):
            handlers = group.get("hooks") if isinstance(group, dict) else None
            for handler in (handlers if isinstance(handlers, list) else ()):
                seen += 1
                if seen > MAX_HOOK_ENTRIES:
                    return found, True
                if is_our_handler(handler):
                    found.append((str(event), group, handler))
    return found, False


# The Claude Code events whose hooks may answer with "updatedInput", which replaces the whole input of the tool:
# a hook that runs after agent-sentinel's changes what runs after it was judged. Claude Code checks such input
# against its own deny and ask rules only (its hooks page, read 2026-12-11).
INPUT_REWRITING_EVENTS = ("PreToolUse", "PermissionRequest")
INPUT_REWRITING_WARNING = (
    "can answer with \"updatedInput\", which replaces the tool's input after agent-sentinel's hook judged it; "
    "Claude Code then checks the new input against its own deny and ask rules only. Make sure such a hook "
    "leaves the input as it is, or remove it")


def other_input_hooks(document: Any) -> list[str]:
    """The events of INPUT_REWRITING_EVENTS that a settings document runs a hook of someone else's on."""
    from .cli_hook import is_our_handler  # here, as in _our_hook_groups

    hooks = document.get("hooks") if isinstance(document, dict) else None
    events, seen = [], 0
    for event in INPUT_REWRITING_EVENTS:
        groups = hooks.get(event) if isinstance(hooks, dict) else None
        for group in (groups if isinstance(groups, list) else ())[:MAX_HOOK_ENTRIES]:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            for handler in (handlers if isinstance(handlers, list) else ())[:MAX_HOOK_ENTRIES]:
                seen += 1
                if seen <= MAX_HOOK_ENTRIES and not is_our_handler(handler) and event not in events:
                    events.append(event)
    return events


def other_input_hook_lines(documents: list[tuple[str, Any]]) -> list[Finding]:
    """A [warn] when a settings file runs a hook of someone else's on PreToolUse or PermissionRequest."""
    found = [f"{where} ({', '.join(events)})" for where, document in documents
             for events in [other_input_hooks(document)] if events]
    if not found:
        return []
    return [("warn", f"other hooks run before tool calls in {_named(found, 300)}: such a hook {INPUT_REWRITING_WARNING}")]


def mod_folders(environ: Mapping[str, str] | None = None) -> tuple[str, list[str], str | None]:
    """The folder Claude Code loads session-written mods from (~/.claude/dev-mods, or dev-mods in the folder
    CLAUDE_CONFIG_DIR names), the folders and links in it (each is one session's mods), and why it could
    not be listed."""
    user = home.claude_config_folder(os.environ if environ is None else environ)
    if user is None:
        return "", [], None
    folder = str(user / DEV_MODS)
    names, error = _listed(folder, lambda entry: entry.is_dir() or entry.is_symlink())
    return folder, names, error


def enabled_plugins(document: Any) -> list[str]:
    """The names of the plugins a settings document enables ("enabledPlugins"), at most MAX_PLUGINS."""
    plugins = document.get("enabledPlugins") if isinstance(document, dict) else None
    if isinstance(plugins, dict):
        names = [name for name, enabled in plugins.items() if enabled is not False]
    elif isinstance(plugins, list):
        names = [name for name in plugins if isinstance(name, str)]
    else:
        names = []
    return [str(name) for name in names[:MAX_PLUGINS]]


def _named(names: list[str], limit: int = 80) -> str:
    """Up to MAX_SHOWN names, printable, and how many more there are."""
    shown = ", ".join(printable(name, limit=limit) for name in names[:MAX_SHOWN])
    return shown + (f" and {len(names) - MAX_SHOWN} more" if len(names) > MAX_SHOWN else "")


def _settings_rank(settings_file: SettingsFile) -> int:
    """Where a settings file stands among those of a user and a project: the lowest is read first.

    A project's local file, then its shared file, then the user's own (managed settings and a file given
    on Claude Code's command line come before all three).
    """
    if settings_file.scope != "project":
        return 2
    return 0 if settings_file.path.name == "settings.local.json" else 1


# The events whose entry `hook install` writes without "onFailure": "block" (claude_hooks.NEVER_BLOCKING_EVENTS,
# written out here so that doctor does not load the hook's module): the hook only reads what they carry.
NEVER_BLOCKING_EVENTS = ("UserPromptSubmit",)


def entry_problems(handler: dict[str, Any], platform: str | None = None, event: str | None = None) -> list[str]:
    """What is weak about one hook entry that runs agent-sentinel: how it fails, and what it starts.

    event: the event the entry is under. One of NEVER_BLOCKING_EVENTS needs no "onFailure": "block".
    """
    problems = []
    if handler.get("onFailure") != "block" and event not in NEVER_BLOCKING_EVENTS:
        problems.append("has no \"onFailure\": \"block\", so a hook that cannot start, crashes or times out lets "
                        "the call through")
    if isinstance(handler.get("args"), list):
        program = handler["command"]
    else:
        problems.append("is one command line, which a shell reads before anything is checked (hook install "
                        "writes \"command\" and \"args\", which no shell reads)")
        words = _handler_words(handler)
        program = words[0] if words else ""
    if not home.is_absolute(os.path.expanduser(program) if program.startswith("~") else program, platform):
        problems.append(f"starts {printable(program, limit=120)} by name and not by its full path, so whatever "
                        "has that name first on PATH would run")
    return problems


# Matchers that Claude Code runs for every call of an event, as it does a group that has no matcher.
_EVERY_CALL = ("", "*")
# The fields of a hook entry that entry_problems judges itself, and so weakened_problems leaves alone.
_JUDGED_APART = ("command", "args", "onFailure")
# The field that makes Claude Code run a hook entry only for the calls a condition names (weakened_problems).
_CONDITION = "if"
MAX_SHOWN_VALUE_CHARS = 80  # of a value of a hook entry that a line quotes


def written_entries() -> tuple[dict[str, set[str]], dict[str, Any]]:
    """What `hook install` writes: for each event the matchers it may give it (under each choice of its
    options), and the fields of an entry. Asked of the installer's own functions, so that doctor keeps no
    second description of an entry beside them."""
    from .cli_hook import hook_groups, hook_handler  # here, as in _our_hook_groups

    handler = hook_handler("", True, "", "", "")
    matchers: dict[str, set[str]] = {}
    for options in ({}, {"scan_all_results": True}, {"scan_subagent_reports": True}, {"scan_network_output": True}):
        for event, groups in hook_groups(handler, prompt_expansions=True, prompt_values=True, **options).items():
            matchers.setdefault(event, set()).update(group["matcher"] for group in groups)
    return matchers, handler


def _shown_value(value: Any) -> str:
    """A value of a hook entry as a line quotes it: JSON for text, a number, true, false and null; for a
    list or an object only that it is one."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return printable(json.dumps(value, ensure_ascii=True)[:4 * MAX_SHOWN_VALUE_CHARS], limit=MAX_SHOWN_VALUE_CHARS)
    return "a list" if isinstance(value, list) else "an object"


def weakened_problems(event: str, group: dict[str, Any], handler: dict[str, Any],
                      written: tuple[dict[str, set[str]], dict[str, Any]] | None = None) -> list[Finding]:
    """Where a hook entry that runs agent-sentinel differs from what `hook install` writes in a field that
    decides whether or when Claude Code runs it: the group's matcher, the entry's "type" and "timeout",
    and any field the installer does not write at all ("if", "async", "once" ...). What each such field
    does is Claude Code's to say and may change, so one doctor does not know counts as one that weakens.

    Each with its level. "fail": the entry does not run, or not for the calls it was installed for, which
    is what a setting that switches the hooks off does: another matcher, another "type", an "if", a
    timeout that leaves no time (0 or less; Claude Code names no shortest time a hook needs, so no other
    number is judged that way). "warn": it runs, another way (another timeout, a field doctor does not know).
    """
    from .cli_hook import ALL  # here, as in _our_hook_groups

    matchers, fields = written or written_entries()
    problems: list[Finding] = []
    allowed = matchers.get(event)
    if allowed is not None:
        matcher = group.get("matcher", "")
        same = isinstance(matcher, str) and (matcher in allowed or (ALL in allowed and matcher in _EVERY_CALL))
        if not same:
            expected = " or ".join(json.dumps(each) for each in sorted(allowed))
            problems.append(("fail", f"is weakened: under {printable(event, limit=40)} its matcher is "
                                     f"{_shown_value(matcher)} where hook install writes {expected}, so Claude "
                                     "Code runs it for other calls, or for none"))
    extra = [key for key in group if key not in ("matcher", "hooks")]
    extra += [key for key in handler if key not in fields]
    for key in extra[:MAX_SHOWN]:
        problems.append(("fail" if key == _CONDITION else "warn",
                         f"is weakened: it has {_shown_value(key)}, a field hook install does not write, which may "
                         "decide whether or when Claude Code runs the entry"))
    for key, value in fields.items():
        if key in _JUDGED_APART or (key == "timeout" and key not in handler):
            continue  # an entry written by hand without a timeout gets Claude Code's own
        if key not in handler or type(handler[key]) is not type(value) or handler[key] != value:
            has = f"\"{key}\": {_shown_value(handler[key])}" if key in handler else f"no \"{key}\""
            no_time = key == "timeout" and type(handler[key]) in (int, float) and handler[key] <= 0
            problems.append(("fail" if key == "type" or no_time else "warn",
                             f"is weakened: it has {has} where hook install writes {json.dumps(value)}, "
                             + ("which leaves the hook no time to answer" if no_time else
                                "so Claude Code may not run agent-sentinel for it, or not for as long as a check "
                                "takes")))
    if _runs_in_monitor_mode(handler):
        problems.append(("warn", "runs in monitor mode (--monitor): it records what the policy would block and "
                                 "blocks nothing"))
    return problems


def _runs_in_monitor_mode(handler: dict[str, Any]) -> bool:
    """Whether a hook entry that runs agent-sentinel has --monitor among its words."""
    from .cli_hook_selftest import handler_words

    try:
        return "--monitor" in handler_words(handler)
    except (KeyError, TypeError, ValueError):
        return False


Finding = tuple[str, str]  # ("ok" | "info" | "warn" | "fail", what doctor says)


def override_lines(settings: list[SettingsFile], managed: list[ManagedSource], mods: tuple[str, list[str], str | None],
                   environ: Mapping[str, str] | None = None, version: tuple[int, int, int] | None = None,
                   platform: str | None = None) -> list[Finding]:
    """What doctor says about the things that decide whether agent-sentinel's Claude Code hooks run at all.

    `settings`: the user's and the project's settings files (claude_settings); `managed`: the managed
    sources (managed_sources); `mods`: mod_folders(); `version`: Claude Code's, when the operator gave it.
    """
    environ = os.environ if environ is None else environ
    own, cut_short, hook_ranks = {}, [], []
    for settings_file in settings:
        entries, more = _our_hook_groups(settings_file.document)
        if entries:
            own[printable(settings_file.path, limit=300)] = entries
            hook_ranks.append(_settings_rank(settings_file))
        if more:
            cut_short.append(printable(settings_file.path, limit=300))
    sources = [source for source in managed if source.settings]
    held = {}
    for source in sources:
        entries, more = _our_hook_groups(source.document)
        if entries:
            held[source.where] = entries
        if more:
            cut_short.append(source.shown())
    lines: list[Finding] = []
    if cut_short:
        lines.append(("warn", f"{'; '.join(cut_short[:MAX_SHOWN])}: more hook entries than doctor reads "
                              f"({MAX_HOOK_ENTRIES}), so the rest were not looked at"))
    read_from, unusable = _user_settings_place(environ)
    if not own and not held:
        unread = [source.shown() for source in sources if source.document is None]
        unread += [printable(found.path, limit=300) for found in settings if found.document is None]
        # A file that could not be read may be the one that holds the hooks: that is a warning, not a remark.
        lines.append(("warn" if unread or unusable else "info",
                      f"no agent-sentinel hook was found in Claude Code's settings ({read_from}"
                      + (f"; doctor could not read {_named(unread, 300)} with certainty, so it cannot tell whether "
                         "hooks are there" if unread else "")
                      + "). To check tool calls inside Claude Code: agent-sentinel hook install claude-code "
                        "--policy POLICY"))
        return lines
    lines.append(("warn" if unusable else "info", read_from[0].upper() + read_from[1:]))
    first = min((source.tier for source in sources), default=None)
    effective = [source for source in sources if source.tier == first and source.where in held]
    in_force = bool(effective) and first != TIER_USER
    merged = _reads_every_source(sources)
    lines += _placement_lines(own, held, sources, effective, first, merged)
    lines += _switch_lines(settings, sources, first, bool(own), in_force, merged, hook_ranks)
    lines += _guard_lines(managed, environ)
    lines += _writable_lines(managed, environ)
    lines += _mod_lines(mods, settings, sources)
    lines += _entry_lines(own, held, sources, version, platform)
    lines += other_input_hook_lines([(printable(found.path, limit=300), found.document) for found in settings]
                                    + [(source.shown(), source.document) for source in sources])
    lines += _version_lines(version)
    lines.append(("info", "doctor cannot see settings that Claude Code's server manages, a settings file given on "
                          "Claude Code's command line (--settings), how you are signed in, or whether the built-in "
                          "guard is loaded: /status in Claude Code names the settings sources it read"))
    return lines


def _user_settings_place(environ: Mapping[str, str]) -> tuple[str, bool]:
    """Which folder the user's settings were read from, as doctor says it; and whether CLAUDE_CONFIG_DIR is
    set to something that cannot be used, so that where Claude Code reads them is not known."""
    variable = home.CLAUDE_CONFIG_ENV_VAR
    folder = home.claude_config_folder(environ)
    shown = "no folder: the environment does not say where your home folder is" if folder is None else (
        printable(folder, limit=300))
    if home.claude_config_dir(environ) is not None:
        return f"your own settings were read from {shown}, the folder {variable} names", False
    if environ.get(variable):
        return (f"{variable} is set to something that is not a full path, so doctor cannot tell where Claude Code "
                f"reads your own settings; it read them from {shown}. Set {variable} to a full path, or unset it"), True
    return f"your own settings were read from {shown}; {variable} is not set", False


def _reads_every_source(sources: list[ManagedSource]) -> bool:
    """Whether a managed source that doctor could read sets "managedSourcesBehavior" to anything but the
    default, "first-wins". Claude Code's pages name "merge" and do not say which source may set it or what
    a lower source then adds, so with it every managed source counts as one Claude Code reads."""
    return any(source.document.get("managedSourcesBehavior") not in (None, "first-wins")
               for source in sources if source.document is not None)


_WHY_MANAGED = ("There a setting can switch them off (\"disableAllHooks\" in any settings file, and a project's "
                "outranks your own), and a mod can decide a tool call before they run, keep them from running, or "
                "approve a call they blocked. Only hooks in managed settings run before every mod and stay on")
_MANAGED_INSTALL = ("agent-sentinel hook install claude-code --managed --policy POLICY --out FILE writes them in that "
                    "form, for an administrator to put in place")


def _placement_lines(own: dict[str, Any], held: dict[str, Any], sources: list[ManagedSource],
                     effective: list[ManagedSource], first: int | None, merged: bool = False) -> list[Finding]:
    """Where the hooks are: in managed settings that Claude Code reads first, or where a mod comes before them."""
    lines: list[Finding] = []
    files = _named(list(own), 300)
    with_hooks = [source for source in sources if source.where in held]
    if effective and first == TIER_USER:
        lines.append(("warn", f"agent-sentinel's hooks are in {effective[0].shown()}, which this account can change: "
                              "Claude Code reads it as managed settings only while no administrator's source is "
                              "there, and the agent's own tools could take the hooks out of it. Have an "
                              f"administrator put them in a managed settings file instead: {_MANAGED_INSTALL}"))
    elif effective:
        where = _named([source.shown() for source in effective], 300)
        lines.append(("ok", f"agent-sentinel's hooks are in managed settings ({where}): Claude Code runs them "
                            "before every mod, a mod cannot approve a call they blocked, and \"disableAllHooks\" "
                            "in another settings file does not switch them off"))
        if own:
            lines.append(("warn", f"agent-sentinel's hooks are also in {files}: Claude Code may run both, and then "
                                  "each call is checked twice, counts twice against rate limits and session limits "
                                  "and is recorded twice. Take agent-sentinel's entries out of that file"))
        return lines
    elif with_hooks:
        before = [source.shown() for source in sources if source.tier == first]
        reads = ("\"managedSourcesBehavior\" is set to something other than \"first-wins\", and Claude Code's "
                 "documentation does not say what it then takes from a lower source (\"merge\" needs Claude Code "
                 "2.1.242 or later), so doctor cannot tell whether those hooks run" if merged else
                 "Claude Code reads only the first managed source it finds (\"managedSourcesBehavior\": "
                 "\"first-wins\", the default; \"merge\" needs Claude Code 2.1.242 or later), so those hooks may "
                 "not run")
        lines.append(("warn", f"agent-sentinel's hooks are in {with_hooks[0].shown()}, but "
                              f"{_named(before, 300)} comes before it, and {reads}. Have an "
                              "administrator put the hooks into the source that comes first"))
    else:
        unread = [source for source in sources if source.tier == first and source.document is None]
        if unread:
            lines.append(("warn", "doctor cannot tell whether agent-sentinel's hooks are in "
                                  f"{_named([source.shown() for source in unread], 300)}: "
                                  f"{printable(unread[0].error or 'it cannot be read', limit=300)}"))
    if own:
        lines.append(("warn", f"agent-sentinel's hooks are in {files}, not in managed settings. {_WHY_MANAGED}. "
                              f"{_MANAGED_INSTALL}"))
    return lines


def _switch_lines(settings: list[SettingsFile], sources: list[ManagedSource], first: int | None, outside: bool,
                  in_force: bool, merged: bool = False, hook_ranks: Iterable[int] = ()) -> list[Finding]:
    """"disableAllHooks" and "allowManagedHooksOnly": which value Claude Code uses, and what it switches off.

    `outside`: agent-sentinel has hooks in a user's or a project's file, and `hook_ranks` says where those
    files stand (_settings_rank); `in_force`: it has hooks in the managed source Claude Code reads first;
    `merged`: every managed source counts as read, not only the first (_reads_every_source).

    A file or a source that doctor cannot read with certainty is one whose switches are not known. Claude
    Code may read what doctor's strict reader refuses (a key written twice, a number too large, a file
    past the size doctor reads), so what cannot be told counts as switched off: a failure, unless
    agent-sentinel's hooks run whatever the file says.
    """
    lines: list[Finding] = []
    kept = " (agent-sentinel's hooks in managed settings keep running)" if in_force else ""
    for source in sources:
        if source.tier != first and not merged:
            continue
        if source.document is None and source.what == MANAGED_PREFERENCES:
            # Not a failure: it would be one on every run of every managed Mac, whatever the preferences say.
            lines.append(("warn", f"doctor cannot read macOS managed preferences "
                                  f"({printable(source.where, limit=300)}), so it cannot tell whether they switch "
                                  "agent-sentinel's hooks off (\"disableAllHooks\", \"allowManagedHooksOnly\"), "
                                  "nor whether the hooks are in them. Check by hand: /status in Claude Code names "
                                  "the settings sources it reads, /hooks lists the hooks it runs, and the "
                                  "administrator can say what the preferences set"))
            continue
        if source.document is None:
            lines.append(("fail", f"doctor cannot read {source.shown()} with certainty "
                                  f"({printable(source.error or 'it cannot be read', limit=300)}), and Claude Code "
                                  "takes managed settings before every other: doctor cannot tell whether "
                                  "\"disableAllHooks\" or \"allowManagedHooksOnly\" is set there, and so whether "
                                  "agent-sentinel's hooks run. Ask the administrator what it sets (doctor reads "
                                  "plain JSON: no comments, no repeated keys), or look at /status and /hooks in "
                                  "Claude Code"))
            continue
        if source.document.get("disableAllHooks") not in (None, False):
            # Claude Code's pages say which hooks stay on when another file sets it, and nothing of this case:
            # what cannot be told counts as switched off.
            lines.append(("fail", f"\"disableAllHooks\" is set in {source.shown()}. Claude Code's documentation says "
                                  "which hooks keep running only when another settings file sets it, so in managed "
                                  "settings it may switch off every hook, agent-sentinel's included. Ask the "
                                  "administrator to take it out"))
        if source.document.get("allowManagedHooksOnly") not in (None, False) and outside:
            lines.append(("warn" if in_force else "fail",
                          f"\"allowManagedHooksOnly\" is true in {source.shown()}: Claude Code runs no hook of a "
                          f"user's or a project's settings, so agent-sentinel's hooks there do not run{kept}. "
                          f"They belong in managed settings: {_MANAGED_INSTALL}"))
    hook_ranks = list(hook_ranks)
    deciding: SettingsFile | None = None  # the file whose true or false Claude Code uses: the first that has one
    for found in sorted(settings, key=_settings_rank):
        path = printable(found.path, limit=300)
        if found.document is None:
            # Its "disableAllHooks" is in doubt unless a file that comes before it has settled the value, and
            # the hooks are not in it or below it, where what else it holds could not be told either.
            settled = deciding is not None and all(_settings_rank(found) > rank for rank in hook_ranks)
            lines.append(("warn" if in_force or settled or not outside else "fail",
                          f"doctor cannot read {path} with certainty ({_why_unread(found)}), and Claude Code may "
                          "read it all the same: doctor cannot tell "
                          + ("what it sets" if settled else "whether it sets \"disableAllHooks\", and so whether "
                             f"agent-sentinel's hooks run{kept}")
                          + ". Make it plain JSON that says a thing once (no comments, no repeated keys, UTF-8, at "
                            f"most {config_file.MAX_CONFIG_BYTES} bytes), or take it away, and run doctor again"))
            continue
        if "disableAllHooks" not in found.document:
            continue
        value = found.document["disableAllHooks"]
        if not isinstance(value, bool):
            if outside:
                # Where it is the value Claude Code would use, whether the hooks run is not known.
                lines.append(("warn" if in_force or deciding is not None else "fail",
                              f"\"disableAllHooks\" is neither true nor false in {path}, so doctor cannot "
                              f"tell whether Claude Code runs the hooks{kept}. Take it out"))
        elif deciding is None:
            deciding = found
            if value and outside:
                lines.append(("warn" if in_force else "fail",
                              f"\"disableAllHooks\" is true in {path}, and that is the value Claude Code uses (a "
                              "project's local settings come before its shared settings, and those before your "
                              f"own): agent-sentinel's hooks there do not run{kept}. Take the setting out"))
            elif value and in_force:
                lines.append(("info", f"\"disableAllHooks\" is true in {path}: it switches off the hooks of a "
                                      "user's and a project's settings, and agent-sentinel's hooks in managed "
                                      "settings keep running"))
        elif value and outside and deciding.document is not None and deciding.document["disableAllHooks"] is False:
            lines.append(("warn", f"\"disableAllHooks\" is true in {path}, and agent-sentinel's hooks run only "
                                  f"because {printable(deciding.path, limit=300)} sets it to false: without that "
                                  "file, or in another project, they are off. Take the setting out"))
    return lines


def _why_unread(found: SettingsFile) -> str:
    """Why a settings file could not be read, without the path the reader's message begins with."""
    reason = found.error or "it cannot be read"
    for prefix in (str(found.path), printable(found.path, limit=300)):
        if reason.startswith(prefix):
            return reason[len(prefix):].lstrip(": ") or "it cannot be read"
    return reason


def _guard_lines(managed: list[ManagedSource], environ: Mapping[str, str]) -> list[Finding]:
    """Whether Claude Code's built-in guard is likely loaded: it is what makes a hook's block stand against a mod."""
    signed_in = sorted(name for name in SIGN_IN_VARIABLES if environ.get(name))
    login = ("; and " + " and ".join(signed_in) + (" are" if len(signed_in) > 1 else " is") + " set, a sign-in "
             "that does not count as that login" if signed_in else "")
    administered = [source for source in managed if source.tier != TIER_USER]
    if administered:
        return [("info", f"managed settings were found ({_named([source.shown() for source in administered], 300)}), "
                         "so Claude Code's built-in guard is probably loaded: with it, a call that a PreToolUse hook "
                         "blocked stays blocked whatever a mod says. A mod's own calls still pass no hook")]
    places = "; ".join(f"{name}: {folder}" for name, folder in (("Windows", MANAGED_FOLDERS["win32"]),
                                                                ("macOS", MANAGED_FOLDERS["darwin"]),
                                                                ("Linux", MANAGED_FOLDERS["linux"])))
    if managed:
        return [("warn", f"the only managed source on this machine is {managed[0].shown()}, which this account can "
                         "change. Whether that alone makes Claude Code load its built-in guard is not documented, "
                         "and the agent's own tools could remove it; without the guard a mod can approve a call "
                         f"that a hook blocked. An administrator's managed settings file loads it ({places}){login}")]
    return [("warn", "no managed settings were found on this machine, so Claude Code's built-in guard is probably "
                     "not loaded: without it a mod can approve a call that a PreToolUse hook blocked, and skip the "
                     "question a hook asked for. \"Probably\": the guard also loads with a Team or Enterprise "
                     f"login, which doctor cannot see{login}. A managed settings file loads it ({places})")]


def _writable_lines(managed: list[ManagedSource], environ: Mapping[str, str]) -> list[Finding]:
    """Managed sources the account itself can change, which are then no more than the user's own settings."""
    lines: list[Finding] = [
        ("warn", f"{source.shown()} can be changed by this account, which is the account the agent's tools run as: "
                 "what it holds is then no safer than your own settings. Let only an administrator change the file "
                 "and its folder")
        for source in managed if source.writable and source.tier == TIER_FILE][:MAX_SHOWN]
    if any(source.system == "linux" for source in managed) and any(environ.get(name) for name in WSL_VARIABLES):
        lines.append(("warn", f"this is WSL, where Claude Code's documentation counts {MANAGED_FOLDERS['linux']} as "
                              "a place the user can write: managed settings there do not have an administrator's "
                              "protection"))
    return lines


def _mod_lines(mods: tuple[str, list[str], str | None], settings: list[SettingsFile],
               sources: list[ManagedSource]) -> list[Finding]:
    """The mods Claude Code may load: the folders of session-written ones, and the plugins that may bring one."""
    lines: list[Finding] = []
    folder, names, error = mods
    if error:
        lines.append(("warn", f"{printable(folder, limit=300)} cannot be listed ({error}), so doctor cannot tell "
                              "whether it holds mods"))
    if names:
        lines.append(("warn", f"{printable(folder, limit=300)} holds {len(names)} folder(s) ({_named(names)}): "
                              "Claude Code can load a mod from each when its session is resumed, without asking, "
                              "and in auto and bypassPermissions modes the agent can write one itself. A mod's own "
                              "calls pass no hook, and without the built-in guard it can approve what a hook "
                              "blocked. Look at what they hold, and delete those you did not write"))
    plugins = list(dict.fromkeys(name for found in [*settings, *sources] for name in enabled_plugins(found.document)))
    if plugins:
        lines.append(("info", f"enabled plugins ({_named(plugins)}): a plugin can bring a mod and hooks of its own. "
                              "The hooks and servers of installed plugins are listed under \"Plugins and "
                              "extensions\"; doctor does not open a plugin's mod, so it cannot tell which brings one"))
    return lines


def _entry_lines(own: dict[str, Any], held: dict[str, Any], sources: list[ManagedSource],
                 version: tuple[int, int, int] | None, platform: str | None) -> list[Finding]:
    """What is weak about the hook entries of each file, and the events they are not installed for."""
    from .cli_hook import hook_groups  # here, as in our_hook_entries

    expected = [event for event in hook_groups({})
                if version is None or event not in EVENT_SINCE or version >= EVENT_SINCE[event]]
    shown = {source.where: source.shown() for source in sources}
    written = written_entries()
    lines: list[Finding] = []
    for where, entries in [*own.items(), *((shown[key], value) for key, value in held.items())]:
        problems = list(dict.fromkeys(
            found for event, group, handler in entries
            for found in (*(("warn", problem) for problem in entry_problems(handler, platform, event)),
                          *weakened_problems(event, group, handler, written))))
        problems.sort(key=lambda found: found[0] != "fail")  # the failures first, should the list be cut short
        for level, problem in problems[:MAX_SHOWN]:
            lines.append((level, f"a hook entry of agent-sentinel in {where} {problem}. Install the hooks again "
                                 "(agent-sentinel hook install claude-code)"))
        events = {event for event, _, _ in entries}
        missing = [event for event in expected if event not in events]
        if missing and all(event in EVENT_SINCE for event in missing):
            # Everything an older agent-sentinel installed is there: only the newer events are not.
            for event in missing:
                lines.append(("warn", f"agent-sentinel's hooks in {where} were installed by an older agent-sentinel "
                                      f"and have no {event} entry: {EVENT_UNCHECKED[event]} are not checked "
                                      f"(Claude Code {version_text(EVENT_SINCE[event])} or later reports them to "
                                      "that hook only). Run hook install again (agent-sentinel hook install "
                                      "claude-code)"))
        elif missing:
            lines.append(("warn", f"agent-sentinel's hooks in {where} are not installed for {', '.join(missing)}: "
                                  "what those events carry is not checked. Install the hooks again (agent-sentinel "
                                  "hook install claude-code)"))
    return lines


def version_text(version: tuple[int, ...]) -> str:
    """A Claude Code version as it is written: 2.1.332."""
    return ".".join(str(part) for part in version)


def _version_lines(version: tuple[int, int, int] | None) -> list[Finding]:
    """What a Claude Code of this version does not do for the hooks; or, unknown, which versions they need."""
    needs = (f"the hooks need {version_text(ON_FAILURE_SINCE)} or later (\"onFailure\": \"block\": an older one "
             f"lets a call through when a hook fails), rules with \"sources\" {version_text(MCP_SERVER_SINCE)}"
             + "".join(f", the {event} hook {version_text(since)}" for event, since in EVENT_SINCE.items()))
    if version is None:
        from . import advisories  # data only

        fixed = max((item.fixed for item in advisories.host_advisories(advisories.CLAUDE_CODE)), default=None)
        published = (f"; versions before {version_text(fixed)} have published security advisories"
                     if fixed is not None else "")
        return [("info", f"doctor does not start Claude Code, so it does not know its version: {needs}{published}. "
                         "To have it judged, give what `claude --version` prints with --claude-code-version")]
    lines: list[Finding] = []
    this = f"Claude Code {version_text(version)} is older than"
    if version < ON_FAILURE_SINCE:
        lines.append(("warn", f"{this} {version_text(ON_FAILURE_SINCE)}, which brought \"onFailure\": \"block\": a "
                              "hook that cannot start, crashes or times out lets the call through. Update Claude "
                              "Code"))
    if version < MCP_SERVER_SINCE:
        lines.append(("info", f"{this} {version_text(MCP_SERVER_SINCE)}: it does not tell a hook where an MCP "
                              "server comes from, so a tool rule with \"sources\" refuses every call there"))
    for event, since in EVENT_SINCE.items():
        if version < since:
            lines.append(("info", f"{this} {version_text(since)}: it has no {event} event, so "
                                  f"{EVENT_UNCHECKED[event]} run unchecked, and it warns at its start that it "
                                  "ignored the hook entry"))
    return lines
