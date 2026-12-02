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

Every check is bounded: at most MAX_CONTROL_FILES files, MAX_DRY_RUNS policy
evaluations, MAX_PATH_ARGUMENTS arguments of one server, MAX_STARTUP_FILES
start-up files of the installation.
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

# The write calls a policy is dry-run with, and the arguments that name the file.
WRITE_CALLS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Write", ("file_path",)), ("Edit", ("file_path",)), ("MultiEdit", ("file_path",)),
    ("NotebookEdit", ("notebook_path",)), ("write_file", ("path",)), ("edit_file", ("path",)),
    ("move_file", ("source", "destination")),
)
MAX_CONTROL_FILES = 1000
MAX_DRY_RUNS = 20_000
MAX_PATH_ARGUMENTS = 1000
MAX_SHOWN = 5  # files named in one line; the rest are counted
MAX_FOLDER_DEPTH = 128
MAX_STARTUP_FILES = 32  # start-up files of the installation's site-packages folder that the dry run names
MAX_HOOK_COMMAND_CHARS = 16 * 1024  # of a hook's "command" text that is split into words
# Claude Code's settings files, relative to the user's folder and to the project (the current folder).
USER_SETTINGS = (Path(".claude") / "settings.json",)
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
    """Claude Code's settings files that exist: the user's (~/.claude/settings.json) and the project's (in `cwd`)."""
    environ = os.environ if environ is None else environ
    user = home.user_folder(environ)
    project = Path(cwd if cwd is not None else os.getcwd())
    candidates = [(user / name, "user") for name in USER_SETTINGS] if user is not None else []
    candidates += [(project / name, "project") for name in PROJECT_SETTINGS]
    found, seen = [], set()
    for path, scope in candidates:
        key = path_key(str(path))
        if key in seen or not path.is_file():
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


def hook_paths(settings: list[SettingsFile]) -> list[tuple[str, str]]:
    """(what, path) of each --policy, --audit, --audit-key-file and --state-dir that agent-sentinel's Claude Code
    hooks are given."""
    from .cli_hook import is_our_handler  # here: cli_hook imports what imports cli_doctor, which imports this module

    options = {"--policy": "hook policy", "--audit": "hook audit log", "--audit-key-file": "hook audit key file",
               "--state-dir": "hook state folder"}
    found = []
    for settings_file in settings:
        hooks = (settings_file.document or {}).get("hooks")
        for groups in (hooks.values() if isinstance(hooks, dict) else ()):
            for group in (groups if isinstance(groups, list) else ()):
                handlers = group.get("hooks") if isinstance(group, dict) else None
                for handler in (handlers if isinstance(handlers, list) else ()):
                    if not is_our_handler(handler):
                        continue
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
