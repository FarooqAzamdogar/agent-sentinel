"""`agent-sentinel doctor`: one read-only check of every MCP client configuration. "Am I actually protected?"

    agent-sentinel doctor
    agent-sentinel doctor --config .mcp.json --config .vscode/mcp.json --format json

For each configuration file (those `clients` finds, or the ones given with
--config), each server is one of:

    protected     the proxy is in front of it, and it would start
    bridged       a remote server that wrap --bridge put behind the proxy through the stdio bridge
                  (bridge.py), pinned to an exact version with no known advisory: protected too
    unprotected   it starts the server directly, or the proxy runs in monitor mode (which blocks nothing)
    remote        a URL: the proxy speaks stdio only, so it is not in front of it (wrap --bridge can put
                  it there)
    broken        wrapped, but the proxy would not start or would not find what it needs:
                  no policy, a relative or missing policy, a policy that does not load,
                  an unreadable pins file, an env file it cannot use, a command that is
                  not found, an argument a .cmd launcher cannot take, an option value
                  the proxy refuses (checked by the proxy's own functions, such as
                  --max-message-bytes over 1 GiB); or wrapped, but something else may
                  start as the proxy: a launcher written as a relative path, a Python
                  option such as -X pycache_prefix, a package runner (uvx, pipx run)
                  that fetches the name agent-sentinel, which on PyPI is another
                  project's, or fetches agent-sentinel-mcp while the project is not
                  published there (wrapping.launcher_problem, runner_problem), or a
                  variable of the entry's "env" (PYTHONPATH for a Python without -I,
                  UV_INDEX_URL for uvx, USERPROFILE for any: wrapping.env_redirects);
                  in a project's configuration, also a Python started without -I,
                  and on Windows a launcher written without a folder when the project
                  folder holds a program of that name; or bridged, but the bridge is not
                  pinned to an exact version, has a known advisory, or is not the
                  command wrap --bridge wrote (bridge.state_of)

A project's configuration is one kept in a project and shared through its
repository: .mcp.json, .vscode/mcp.json, a project's .cursor/mcp.json,
.github/mcp.json (GitHub Copilot's), and any other --config file inside a
folder under version control (config_scope).
The client is likely started in that project (project_of).

and these are checked too: every policy loads, with its warnings; the audit
and pins folders can be written; no two servers share a pins file; npx and
uvx packages are pinned to a version; and which env names look like secrets
written in the file (names only: a value is never printed). A leading "~" in
--policy, --audit, --pins, --env-file and an --approve-with command: is the
home folder, as the proxy reads it. An entry whose proxy contains the server
(--contain, a --server-* limit, --sandbox) is reported as contained or
sandboxed, and is broken when that containment cannot be set up on this
machine (containment.check), which includes a bwrap sandbox that would show
the server the audit key file. --audit-key-file, --audit-required and
--audit-max-bytes need --audit, as the proxy says; the key file is never
read here. An entry that lets through methods outside the MCP method table
or extensions the proxy does not implement (--allow-method,
--allow-extension) gets a warning that names them (wrapping.lets_through),
and is broken with more of either than the proxy accepts.

How each server is launched (launch_lines, with launch.py): a package of
advisories.py that is malware fails, one with a known vulnerability warns
(the date of that list is printed: advisories_line),
so does one a letter away from a popular MCP package's name; and so does a
risky command: inline code (sh -c, cmd /c, powershell -EncodedCommand,
node -e, python -c), shell operators in arguments, sudo, a download piped to
a runner, a package from a git repository, a container with --privileged,
the host's root or home folder mounted, host namespaces or no image digest,
a writable bind mount, a mount of an agent's settings folder or of a parent
of the working or the home folder, a port published on every address, a
server told to listen on every address (--host 0.0.0.0, or HOST / MCP_HOST
in the entry's "env": launch.listening_env), and an argument that names a credential file, a whole drive or the whole
home folder. The full command is then printed, never cut short. A package is
found behind a wrapper too (cmd /c npx ..., env, sh -c "npx ...", npm exec,
pnpm dlx, yarn dlx: launch.commands_run). An option that switches a browser's
or a runtime's protection off (--no-sandbox) warns too, and so does what an
entry's own members switch off (setting_lines): the client's question before
a tool call (Gemini CLI's "trust", "autoApprove", "alwaysAllow"), and a
variable of its "env" that makes the server's program load other code.

The control plane (control_plane.py): whether a server, a policy's
allow_args root or a policy's write rules let the agent reach
agent-sentinel's own files (policies, pins, audit logs and their key files,
the hook's state, the session groups, env files, approver programs); and on
POSIX whether other users can read or change them. In a project's
configuration, an approver program or an env file inside the project folder
is broken (the agent's own tools could rewrite them). The installation this
doctor runs from is checked the same four ways, by its real paths (the
package folder, the site-packages folder and its start-up files, a virtual
environment's pyvenv.cfg, the folders of the Python installation, its
standard library and its program): a policy that lets a write tool change
them where this account can write, a write tool's root that holds them, a
server given a folder that holds them, other users who can change them; and
a development install, which the templates' rule cannot see, is said so. All
of these are warnings, as the same findings about the policy file are.

Claude Code hooks (control_plane.override_lines), when Claude Code has a
.claude folder for this account or this project: what can switch
agent-sentinel's hooks off, or decide a call before them. Whether the hooks
are in managed settings (the only place where they run before every mod and
no setting switches them off) or in a user's or a project's file; the
"disableAllHooks" of each settings file and the one Claude Code uses, and
"allowManagedHooksOnly": hooks that do not run are a failure (exit code 1);
whether a managed source is there at all (without one Claude Code's
built-in guard is probably not loaded) and whether this account can change
it; the folders under ~/.claude/dev-mods, by name, and the enabled plugins;
each hook entry (its "onFailure", whether a shell reads it, whether it
starts its program by full path) and the events it is installed for. The
managed sources are the system's (control_plane.managed_sources): a file
and a drop-in folder, on Windows two registry values, on macOS the managed
preferences, which are found and not read. Claude Code is never started,
so its version is judged only when --claude-code-version gives it, and what
only a running Claude Code knows is said to be unknown.

Claude Code's own locks (claude_lock_lines, CLAUDE_CODE_LOCKS), in the same
case: the sandbox's settings, permissions.disableBypassPermissionsMode, the
keys only managed settings may set (allowManagedPermissionRulesOnly,
allowManagedMcpServersOnly, sandbox.network.allowManagedDomainsOnly), and
whether a permissions.deny rule names a credential file. Each row is "ok"
or "info", by the value Claude Code takes from the files doctor reads;
"not available" for the sandbox on native Windows. Reported only: none of
it is a finding or changes the exit code.

Grok Build's Terminal UI (grok_lines), when ~/.grok (or GROK_HOME) is
there and a Claude Code settings file runs agent-sentinel's hook: grok
reads that file's hooks and sends them events `hook claude-code` refuses,
unless its config.toml sets [compat.claude] hooks = false. Codex's own
settings (codex_setting_lines): a line of the user's config.toml that runs
commands without Codex's sandbox or question, or lets sandboxed commands
reach the network, read line by line.

Plugins and extensions (plugins.py, plugin_lines): the MCP servers and
hooks of what is installed for this account, Claude Code's plugins (only
the installs installed_plugins.json records), Gemini CLI's and Qwen Code's
extensions, GitHub Copilot's installed plugins and Codex's plugin cache.
Each server is a warning, with the launch checks; each hook, monitor and
language server goes through the command reader, a warning when it finds a
class or cannot read the command; what cannot be read with certainty is a
warning "not checked". Wrapping them is not offered (the host replaces a
plugin's files when it updates it), and none of this changes the exit code.

--save-baseline FILE records what the configurations, Claude Code's
settings and the servers of its ~/.claude.json hold; --baseline FILE fails
on anything added, changed or removed since (doctor_baseline.py). Saving
the baseline is the only thing doctor writes.

Nothing is changed and no server is started. A configuration may come from
someone else (a project's checked-in .mcp.json), so doctor never runs a
program it names: whether a Python can import agent_sentinel is tried only
for the Python that runs doctor itself. Files it names (policy, pins, env
file) are read only when they are ordinary files of at most
MAX_CHECKED_FILE_BYTES, and a path on another machine (\\\\server\\share on
Windows) is never touched: merely looking at one makes Windows sign in to
that machine with the user's credentials. Neither is a device path
(\\\\?\\..., \\\\.\\..., \\??\\...), which can name another machine too
(_never_opened). Everything read from a configuration or a policy is
printed through `printable`.

--format sarif writes one SARIF 2.1.0 log (sarif.py), for a repository's
code scanning: one result for each [fail] and [warn] line (the [ok] and
[info] lines are not findings), with a rule id from SARIF_RULES and
LAUNCH_RULES, and the configuration or policy file it is about as its
location when that file is inside the current folder; a server's result
names the line its entry begins at. The home folder is written as "~".

Exit codes: 0 every stdio server is protected; 1 a server is not protected
or is broken, a configuration cannot be read, a policy does not load, a
setting switches agent-sentinel's Claude Code, Codex CLI or GitHub Copilot
hooks off (or a file that can do so cannot be read with certainty), an
entry of those hooks does not run as it was installed, or something
differs from the --baseline; 2 a --config file does not exist, or the
--baseline cannot be read.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import __version__, advisories, advisory_file, bridge, clients, config_file, containment, control_plane
from . import doctor_baseline
from . import commands, elicitation, home, launch, mcp_proxy, pins as pins_file, plugins, server_env, session
from .approvers import COMMAND_PREFIX, ApprovalBackend
from .cli_common import (EXIT_FAIL, EXIT_OK, CommandError, full_path, json_document, shell_line, shown_command,
                         shown_path)
from .clients import CLIENTS
from .config_file import ConfigError, read_config
from .control_plane import ControlFile
from .firewall import SERVER_NAME, stop_reason
from .leaks import find_secrets
from .mcp_protocol import name_skeleton
from .pins import pending_path
from .policy import Policy, PolicyError
from .policy_errors import file_error_message
from .server_env import looks_secret  # the proxy's own test, so that doctor and the proxy agree
from .server_env import only_a_reference
from .templates import CREDENTIAL_PATTERN
from .textutil import LazyPattern, printable
from .wrapping import (
    CONTAIN_OPTIONS,
    FLAG_OPTIONS,
    VALUE_OPTIONS,
    ProxyCommand,
    DISTRIBUTION,
    command_line,
    env_redirects,
    installed_version,
    kind_of,
    launcher_problem,
    lets_through,
    mentions_proxy,
    python_letters,
    read_proxy_command,
    shortened_option,
)

HELP = "check, without changing anything, that every server in your MCP client configurations is protected"
DESCRIPTION = (
    "Check every MCP client configuration (or the files given with --config): is each server protected, would "
    "the proxy start, do the policies load, can the logs and pins be written, are packages pinned, is a server "
    "launched in a risky way or from a package with a known problem, and could the agent reach agent-sentinel's "
    "own files or the installation it runs from; where Claude Code is used, what can switch agent-sentinel's "
    "hooks off or decide a call before them; and which MCP servers and hooks installed plugins and extensions "
    "start. Read-only (--save-baseline writes its one file)."
)
EPILOG = """\
exit codes: 0 every stdio server is protected; 1 something is not protected, broken, or unreadable, a setting
switches agent-sentinel's Claude Code, Codex CLI or GitHub Copilot hooks off (or a file that can do so cannot be read
with certainty), an entry of those hooks does not run as it was installed, or something differs from the --baseline;
2 a --config file does not exist, or the --baseline file is missing or is not a baseline

A configuration may come from someone else (a project's .mcp.json), so doctor never starts a program it names
(only the Python running doctor is asked which agent-sentinel it has) and never opens a path on another machine
(\\\\server\\share) or a device path (\\\\?\\, \\\\.\\, \\??\\): on Windows, merely looking at one sends your
sign-in to that machine.

examples:
  agent-sentinel doctor
  agent-sentinel doctor --config .mcp.json --format json
  agent-sentinel doctor --save-baseline ~/.agent-sentinel/baseline.json      later: --baseline FILE
"""

STATUSES = ("protected", "bridged", "unprotected", "remote", "broken")
MAX_POLICY_WARNINGS_SHOWN = 20
# The largest policy or pins file doctor reads (both are small; a configuration could name anything).
MAX_CHECKED_FILE_BYTES = 16 * 1024 * 1024
# A pins file is read up to the size the proxy itself reads: stored definitions can make a real one large.
MAX_CHECKED_PINS_BYTES = pins_file.MAX_FILE_BYTES
# The agent-sentinel version this Python runs, isolated (-I) or not (see _check_launcher), for one run.
_versions: dict[tuple[str, bool], str | None] = {}


@dataclass
class Line:
    """One line of the checklist: "ok", "warn", "fail" or "info", and what it says (already printable).

    `rule`: the rule id of the check that wrote it, where the line alone does not say (a launch check, a
    secret in the file, the control plane); the other lines get theirs from where they stand (sarif_findings).
    """

    level: str
    text: str
    rule: str = field(default="", compare=False)


@dataclass
class ServerReport:
    name: str
    status: str
    lines: list[Line] = field(default_factory=list)
    policy: str | None = None  # full path, when the entry names one
    pins: str | None = None
    pins_seed: str | None = None  # full path of the reviewed lock (--pins-seed), when the entry names one
    audit: str | None = None
    containment: str | None = None  # "contained" or "sandboxed (bwrap)", when the proxy contains the server
    proxied: bool = False  # the entry starts the proxy
    session_group: str | None = None  # its --session-group, if any
    # How its proxy asks a person: its --approve-with backends as the proxy describes them, in order. Empty
    # when it has none, or one the proxy refuses (which makes the entry broken).
    asks_through: list[str] = field(default_factory=list)
    # For the control-plane checks (not printed): the server command, the env file, the approver programs and
    # the audit key file (--audit-key-file; never read here).
    command: list[str] = field(default_factory=list)
    env_file: str | None = None
    approvers: list[str] = field(default_factory=list)
    audit_key: str | None = None
    line: int | None = None  # where the entry begins in the configuration file, when that is certain
    bridge: bridge.Bridge | None = None  # for an entry that wrap --bridge wrote (bridge.state_of)


@dataclass
class ConfigReport:
    client: str | None
    path: Path
    scope: str = "user"
    note: str = ""
    error: str | None = None
    servers: list[ServerReport] = field(default_factory=list)
    extensions: list[str] = field(default_factory=list)
    lines: list[Line] = field(default_factory=list)  # about the file as a whole (session groups)
    entries: Any = None  # the servers as the file holds them, for --save-baseline and --baseline (never printed)


@dataclass
class PolicyReport:
    path: str
    loads: bool
    summary: str
    warnings: list[str] = field(default_factory=list)
    policy: Policy | None = None  # the loaded policy, for the control-plane checks


@dataclass
class Extras:
    """What doctor checks beyond each server: the control plane, and the baseline."""

    control_plane: list[Line] = field(default_factory=list)
    claude_code: list[Line] = field(default_factory=list)  # what can switch the Claude Code hooks off
    claude_locks: list[Line] = field(default_factory=list)  # Claude Code's own locks (claude_lock_lines): report only
    codex: list[Line] = field(default_factory=list)  # the Codex CLI hooks: installed, trusted, switched off
    copilot: list[Line] = field(default_factory=list)  # the GitHub Copilot hooks: installed, switched off
    cursor: list[Line] = field(default_factory=list)  # the Cursor hooks (experimental): installed, failing closed
    gemini: list[Line] = field(default_factory=list)  # the Gemini CLI hooks (experimental): installed, switched off
    qwen: list[Line] = field(default_factory=list)  # the Qwen Code hooks (experimental): installed, switched off
    plugins: list[Line] = field(default_factory=list)  # what installed plugins and extensions start (plugin_lines)
    plugin_servers: list[dict[str, Any]] = field(default_factory=list)  # the same, as data for --format json
    plugin_hooks: list[dict[str, Any]] = field(default_factory=list)
    # Tool names of two servers of one client that are equal or look alike, from their pins files (collision_lines).
    tool_collisions: list[Line] = field(default_factory=list)
    stopped: Line | None = None  # agent-sentinel stop is in force: every call is refused (stop_line)
    advisory_list: Line | None = None  # how old the list of package advisories is (advisories_line)
    bytecode: Line | None = None  # the package has no compiled bytecode, and Python writes none (bytecode_line)
    copilot_file: Line | None = None  # GitHub Copilot's own MCP file was not looked for (copilot_home_line)
    baseline_file: str | None = None  # --baseline
    drift: list[str] = field(default_factory=list)  # what differs from it (names only)
    saved_baseline: str | None = None  # --save-baseline
    baseline_warnings: list[str] = field(default_factory=list)  # what the baseline could not read


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", action="append", default=[], metavar="FILE",
                        help="check this configuration file (repeat for more; default: every one `clients` finds)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text",
                        help="output format (default text); sarif: a SARIF 2.1.0 log for code scanning")
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--save-baseline", metavar="FILE",
                          help="record what the configurations and Claude Code's settings and ~/.claude.json hold "
                               "now (servers, hooks, env overrides, permissions), to compare with later; the only "
                               "file doctor writes")
    baseline.add_argument("--baseline", metavar="FILE",
                          help="fail on any server, hook or setting added, changed or removed since --save-baseline "
                               "wrote FILE (names are shown, never values)")
    parser.add_argument("--claude-code-version", type=_claude_code_version, metavar="VERSION",
                        help="the version of Claude Code, as `claude --version` prints it (2.1.334), to judge what "
                             "its hooks do; doctor never starts Claude Code to ask")
    parser.add_argument("--codex-version", type=_codex_version, metavar="VERSION",
                        help="the version of Codex CLI, as `codex --version` prints it (0.173.0), to judge what its "
                             "hooks do; doctor never starts Codex to ask")
    parser.add_argument("--copilot-version", type=_copilot_version, metavar="VERSION",
                        help="the version of the GitHub Copilot CLI, as `copilot --version` prints it (1.0.119), to "
                             "judge what its hooks do; doctor never starts Copilot to ask")
    parser.add_argument("--cursor-version", type=_cursor_version, metavar="VERSION",
                        help="the version of Cursor, as `cursor --version` prints it (3.32.25), to name the "
                             "advisories it is older than the fix of; doctor never starts Cursor to ask")


# How a version of Claude Code is written: three numbers, each short, at the start of what it prints.
_CLAUDE_CODE_VERSION = re.compile(r"\s*v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?![\d.])")


def _claude_code_version(text: str) -> tuple[int, int, int]:
    """The three numbers of a Claude Code version: "2.1.334", or the whole line `claude --version` prints."""
    found = _CLAUDE_CODE_VERSION.match(text[:200])
    if found is None:
        raise argparse.ArgumentTypeError("--claude-code-version takes a version of three numbers, such as 2.1.334")
    major, minor, patch = (int(part) for part in found.groups())
    return major, minor, patch


# How a version of Codex is written: three numbers, each short, wherever the line it prints has them.
_CODEX_VERSION = re.compile(r"(?<![\d.])v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?![\d.])")


def _codex_version(text: str) -> tuple[int, int, int]:
    """The three numbers of a Codex version: "0.173.0", or the line `codex --version` prints."""
    found = _CODEX_VERSION.search(text[:200])
    if found is None:
        raise argparse.ArgumentTypeError("--codex-version takes a version of three numbers, such as 0.173.0")
    major, minor, patch = (int(part) for part in found.groups())
    return major, minor, patch


def codex_lines(version: tuple[int, int, int] | None) -> list[Line]:
    """What doctor says about the Codex CLI hooks; nothing where Codex has not been used (codex_config.py)."""
    from . import codex_config  # here: only a machine with Codex needs what reads its files

    if not codex_config.codex_present():
        return []
    return [Line(level, text) for level, text in codex_config.doctor_lines(version)]


def _copilot_version(text: str) -> tuple[int, int, int]:
    """The three numbers of a Copilot CLI version: "1.0.119", or the line `copilot --version` prints."""
    found = _CODEX_VERSION.search(text[:200])  # written the same way: three short numbers
    if found is None:
        raise argparse.ArgumentTypeError("--copilot-version takes a version of three numbers, such as 1.0.119")
    major, minor, patch = (int(part) for part in found.groups())
    return major, minor, patch


def _cursor_version(text: str) -> tuple[int, int, int]:
    """The three numbers of a Cursor version: "3.32.25", or the first line `cursor --version` prints."""
    found = _CODEX_VERSION.search(text[:200])  # written the same way: three short numbers
    if found is None:
        raise argparse.ArgumentTypeError("--cursor-version takes a version of three numbers, such as 3.32.25")
    major, minor, patch = (int(part) for part in found.groups())
    return major, minor, patch


HOST_ADVISORY_RULE = "doctor.host-advisory"


def host_advisory_lines(host: str, version: tuple[int, int, int] | None, option: str,
                        say_unknown: bool = True) -> list[Line]:
    """The published advisories of an agent host (advisories.HOST_ADVISORIES) that its version is older than the
    fix of: a [warn] each. Without a version, one [info] line that names them and the option that gives it
    (unless `say_unknown` is False: Claude Code's section says so in its own line about the version)."""
    title = advisories.HOST_TITLES.get(host, host)
    known = advisories.host_advisories(host)
    if not known:
        return []
    if version is None:
        if not say_unknown:
            return []
        newest = control_plane.version_text(advisories.newest_fix(host) or (0, 0, 0))
        ids = ", ".join(item.ids.split(" ")[0] for item in known)
        return [Line("info", f"doctor does not know {title}'s version: versions before {newest} have published "
                             f"advisories ({ids}). To have it judged, give the version with {option}")]
    lines = []
    for item in advisories.host_advisories(host, version):
        when = f" ({item.condition})" if item.condition else ""
        lines.append(Line("warn", f"{title} {control_plane.version_text(version)} is older than "
                                  f"{control_plane.version_text(item.fixed)}, which fixed {item.ids}: "
                                  f"{item.summary}{when}. Update it ({item.source})", HOST_ADVISORY_RULE))
    return lines


def copilot_lines(version: tuple[int, int, int] | None) -> list[Line]:
    """What doctor says about the GitHub Copilot hooks; nothing where Copilot has not been used
    (copilot_config.py)."""
    from . import copilot_config  # here: only a machine with Copilot needs what reads its files

    if not copilot_config.copilot_present():
        return []
    return [Line(level, text) for level, text in copilot_config.doctor_lines(version)]


def copilot_home_line(environ: Mapping[str, str] | None = None) -> Line | None:
    """A [warn] line when COPILOT_HOME is set to something that is no full path: GitHub Copilot's own MCP file
    is then not among the configurations doctor checks (clients.copilot_locations), since the folder Copilot
    reads it from is not for doctor to guess. None otherwise."""
    from . import copilot_config  # here: only a machine with Copilot needs what reads its files

    environ = os.environ if environ is None else environ
    value = environ.get(copilot_config.HOME_VARIABLE, "")
    if not value or copilot_config.copilot_home(environ) is not None:
        return None
    return Line("warn", f"{copilot_config.HOME_VARIABLE} is set to \"{printable(value, limit=200)}\", which is no full "
                        f"path, so GitHub Copilot's own MCP file ({clients.COPILOT_USER_FILE}) was not looked at: "
                        "which folder Copilot reads it from is not for doctor to guess. Set it to a full path, or "
                        "check the file with: agent-sentinel doctor --config FILE", rule="doctor.config-unreadable")


def cursor_lines() -> list[Line]:
    """What doctor says about the Cursor hooks (experimental); nothing where Cursor has not been used
    (cursor_config.py). No page says how a shell reads Cursor's version, so none is asked for."""
    from . import cursor_config  # here: only a machine with Cursor needs what reads its files

    if not cursor_config.cursor_present():
        return []
    return [Line(level, text) for level, text in cursor_config.doctor_lines()]


def gemini_lines() -> list[Line]:
    """What doctor says about the Gemini CLI hooks (experimental); nothing where Gemini CLI has not been used
    (gemini_config.py). Gemini CLI is never started to ask its version."""
    from . import gemini_config  # here: only a machine with Gemini CLI needs what reads its files

    if not gemini_config.gemini_present():
        return []
    return [Line(level, text) for level, text in gemini_config.doctor_lines()]


def qwen_lines() -> list[Line]:
    """What doctor says about the Qwen Code hooks (experimental); nothing where Qwen Code has not been used
    (qwen_config.py). Qwen Code is never started to ask its version."""
    from . import qwen_config  # here: only a machine with Qwen Code needs what reads its files

    if not qwen_config.qwen_present():
        return []
    return [Line(level, text) for level, text in qwen_config.doctor_lines()]


# Devin Local and Devin CLI (formerly Windsurf): the folder of the user's config.json, and the setting in it that
# makes them load Claude Code's hooks ("read_config_from": {"claude": ...}, true when not set). From Devin's
# hooks overview and its read_config_from page, read 2026-12-04.
DEVIN_FOLDER = "devin"
DEVIN_CONFIG = "config.json"


def devin_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    """Where Devin keeps the user's config.json: %APPDATA%\\devin on Windows, ~/.config/devin elsewhere."""
    environ = os.environ if environ is None else environ
    platform = platform or sys.platform
    if platform == "win32":
        appdata = environ.get("APPDATA", "")
        return Path(appdata) / DEVIN_FOLDER if appdata and home.is_absolute(appdata, platform) else None
    user = home.user_folder(environ, platform)
    return user / ".config" / DEVIN_FOLDER if user is not None else None


def devin_lines(settings: list[control_plane.SettingsFile], environ: Mapping[str, str] | None = None,
                platform: str | None = None) -> list[Line]:
    """A warning when Devin is used here and loads a Claude Code settings file that runs agent-sentinel's hook.

    Devin loads the user's and the project's Claude Code settings files by
    default and sends their hooks payloads that are not Claude Code's;
    `hook claude-code` refuses them (claude_hooks._other_host), so every
    tool call of Devin's that the hook sees is refused. Nothing when the
    user's Devin config sets read_config_from.claude to false.
    """
    folder = devin_folder(environ, platform)
    try:
        if folder is None or not folder.is_dir():
            return []
    except OSError:
        return []
    files = [item for item in settings if control_plane.our_hook_entries(item.document)[0]]
    if not files:
        return []
    config = folder / DEVIN_CONFIG
    try:
        document = read_config(config).document if config.is_file() else {}
    except (OSError, ConfigError):
        document = None
    switch = document.get("read_config_from") if isinstance(document, dict) else None
    if isinstance(switch, dict) and switch.get("claude") is False:
        return []
    named = ", ".join(printable(str(item.path)) for item in files[:3])
    why = ("" if document is not None else
           f" ({printable(str(config))} cannot be read, so whether it turns that off cannot be told)")
    return [Line("warn", f"Devin Local and Devin CLI load agent-sentinel's Claude Code hook from {named}{why}, and "
                         "`hook claude-code` refuses every call they send it, as another host's. To use Devin here, "
                         f"set \"read_config_from\": {{\"claude\": false}} in {printable(str(config))}")]


# ---- Claude Code's own locks ----------------------------------------------------------------------------

@dataclass(frozen=True)
class ClaudeLock:
    """One of Claude Code's own hardening settings that doctor reports (claude_lock_lines)."""

    path: tuple[str, ...]  # where it is in a settings document: ("sandbox", "enabled")
    hardened: Any  # the value that locks something down
    default: Any  # Claude Code's value when no file sets it (None: unset)
    managed_only: bool  # Claude Code reads it from managed settings alone
    locked: str  # what the hardened value does
    open: str  # what any other value, or none, leaves open
    sandbox: bool = False  # a setting of the sandbox, which does not run on native Windows
    # The hardened value in your own settings holds against a project's other value (Claude Code 2.1.285 and
    # later, for allowUnsandboxedCommands).
    yours_holds: bool = False

    @property
    def name(self) -> str:
        return ".".join(self.path)


# Claude Code's own locks, as Anthropic's settings reference (code.claude.com/docs/en/settings-reference) and its
# sandboxing page (code.claude.com/docs/en/sandboxing) describe them, read on 2026-12-10: each key's place, the
# value that locks, the default, and whether only managed settings may set it ("Scope: Managed"). They are
# Claude Code's protections, not agent-sentinel's, so doctor reports them and never fails on them.
CLAUDE_CODE_LOCKS = (
    ClaudeLock(("sandbox", "enabled"), True, False, False, "Claude Code runs Bash commands in its sandbox",
               "Bash commands run unsandboxed", sandbox=True),
    ClaudeLock(("sandbox", "failIfUnavailable"), True, False, False,
               "Claude Code refuses to start when its sandbox cannot", "when the sandbox cannot start, Claude Code "
               "runs commands unsandboxed", sandbox=True),
    ClaudeLock(("sandbox", "allowUnsandboxedCommands"), False, True, False,
               "a command the sandbox blocked is never run again outside it",
               "Claude may run a command the sandbox blocked again outside it (dangerouslyDisableSandbox)",
               sandbox=True, yours_holds=True),
    ClaudeLock(("sandbox", "network", "allowManagedDomainsOnly"), True, False, True,
               "the sandbox's network allowlist comes from managed settings alone",
               "domains from your own and a project's settings join the sandbox's network allowlist", sandbox=True),
    ClaudeLock(("permissions", "disableBypassPermissionsMode"), "disable", None, False,
               "no session runs in bypassPermissions mode (--dangerously-skip-permissions is ignored)",
               "a session may run in bypassPermissions mode, where Claude Code asks about nothing"),
    ClaudeLock(("allowManagedPermissionRulesOnly",), True, None, True,
               "only managed settings give permission rules",
               "the allow, ask and deny rules of your own, a project's and a --settings file apply too"),
    ClaudeLock(("allowManagedMcpServersOnly",), True, False, True,
               "only the managed allowlist of MCP servers (allowedMcpServers) applies",
               "the MCP server allowlists of every settings file merge"),
)
MAX_DENY_RULES = 1000  # permissions.deny rules of one settings file that are read for credential files
MAX_SHOWN_RULE_CHARS = 1000  # of one permission rule that is read
_CREDENTIAL_RULE = LazyPattern(CREDENTIAL_PATTERN, re.IGNORECASE)


def _setting(document: Any, path: tuple[str, ...]) -> tuple[bool, Any]:
    """(whether a settings document sets the value at `path`, the value)."""
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return False, None
        document = document[key]
    return True, document


def _value_text(value: Any) -> str:
    """A setting's value as a line quotes it: JSON, printable, short."""
    try:
        text = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        text = "?"
    return printable(text, limit=60)


def claude_lock_lines(settings: list[control_plane.SettingsFile], managed: list[control_plane.ManagedSource],
                      platform: str | None = None) -> list[Line]:
    """doctor's rows for Claude Code's own locks (CLAUDE_CODE_LOCKS), each "ok" (locked) or "info"; never more.

    The value of each is the one Claude Code takes by its order of precedence among the files doctor reads: the
    managed source it reads first (every managed source when "managedSourcesBehavior" says so), then a
    project's local and shared settings, then your own. A key only managed settings may set is read there
    alone, and one written elsewhere is said to be ignored. A file that comes first and cannot be read leaves
    the value unknown. On native Windows the sandbox's rows say that it is not available there.
    """
    platform = platform or sys.platform
    sources = [source for source in managed if source.settings]
    first = min((source.tier for source in sources), default=None)
    merged = control_plane._reads_every_source(sources)
    read_first = [source for source in sources if merged or source.tier == first]
    files = sorted(settings, key=control_plane._settings_rank)
    places: list[_Place] = [_Place(source.shown(), source.document, "managed") for source in read_first]
    places += [_Place(printable(found.path, limit=300), found.document, found.scope) for found in files]
    lines, explained = [], False  # the first sandbox row on Windows says why; the others need not again
    for lock in CLAUDE_CODE_LOCKS:
        lines.append(_lock_line(lock, places, platform, explained))
        explained = explained or lock.sandbox
    lines.append(_deny_line(places))
    return lines


@dataclass
class _Place:
    """A settings document a lock is looked for in, in the order Claude Code takes them."""

    where: str
    document: Any  # None: it cannot be read with certainty
    scope: str  # "managed", "project" or "user"


_NOT_ON_WINDOWS = ": not available on native Windows"
_ON_WINDOWS_WHY = (", where Claude Code runs commands unsandboxed whatever the sandbox's settings say (it runs on "
                   "macOS, Linux and WSL2)")


def _lock_line(lock: ClaudeLock, places: list[_Place], platform: str, explained: bool = False) -> Line:
    """One lock's row: its value, where it comes from, and what that means here."""
    if lock.yours_holds:  # the hardened value of your own file comes before a project's
        places = sorted(places, key=lambda place: 0 if place.scope == "managed" else (
            1 if place.scope == "user" and _setting(place.document, lock.path) == (True, lock.hardened) else 2))
    ignored = []
    for place in places:
        where, document, managed = place.where, place.document, place.scope == "managed"
        if lock.managed_only and not managed:
            if document is not None and _setting(document, lock.path)[0]:
                ignored.append(where)
            continue
        if document is None:
            return Line("info", f"{lock.name}: doctor cannot tell, because {where} comes first and cannot be read "
                                "with certainty")
        found, value = _setting(document, lock.path)
        if found:
            line = _locked_or_open(lock, f"is {_value_text(value)} in {where}", value == lock.hardened
                                   and type(value) is type(lock.hardened), platform, explained)
            if lock.sandbox and place.scope == "project":
                line.text += (" (where managed settings require the sandbox, Claude Code limits what a project's "
                              "file may set: see its sandboxing page)")
            return line
    where = "managed settings, the only place Claude Code reads it" if lock.managed_only else (
        "any settings file doctor reads")
    unset = f"is not set in {where}" + (f" (default {_value_text(lock.default)})" if lock.default is not None
                                         else "")
    line = _locked_or_open(lock, unset, False, platform, explained)
    if ignored:
        line.text += (f". It is set in {control_plane._named(ignored, 300)}, where Claude Code ignores it: only "
                      "managed settings may set it")
    return line


def _locked_or_open(lock: ClaudeLock, said: str, locked: bool, platform: str, explained: bool = False) -> Line:
    """The row of a lock whose value is known: "ok" when it locks, "info" otherwise; on native Windows a setting
    of the sandbox is "not available", never "off" (`explained`: an earlier row has said why)."""
    if lock.sandbox and platform == "win32":
        return Line("info", f"{lock.name} {said}{_NOT_ON_WINDOWS}{'' if explained else _ON_WINDOWS_WHY}"
                    + ("; with this set, Claude Code exits at start-up here if sandbox.enabled is true too"
                       if locked and lock.path == ("sandbox", "failIfUnavailable") else ""))
    return Line("ok", f"{lock.name} {said}: {lock.locked}") if locked else Line("info", f"{lock.name} {said}: "
                                                                                       f"{lock.open}")


def _deny_line(places: list[_Place]) -> Line:
    """Whether a permissions.deny rule of a file doctor reads names a file that holds credentials (the templates'
    CREDENTIAL_PATTERN): Claude Code's own refusal of Read(~/.ssh/**) and the like, which merges across files."""
    named = 0
    for place in places:
        found, rules = _setting(place.document, ("permissions", "deny"))
        if found and isinstance(rules, list):
            named += sum(1 for rule in rules[:MAX_DENY_RULES]
                         if isinstance(rule, str) and _CREDENTIAL_RULE.search(rule[:MAX_SHOWN_RULE_CHARS]))
    if named:
        return Line("ok", f"permissions.deny: {named} rule(s) name a file that holds credentials (.ssh, .aws, .env "
                          "...): Claude Code refuses those uses of its tools in every permission mode")
    return Line("info", "permissions.deny: no rule in the files doctor reads names a file that holds credentials "
                        "(.ssh, .aws, .env ...), such as \"Read(~/.ssh/**)\": Claude Code's own tools may read them "
                        "where agent-sentinel's hook does not refuse it")


def repository_program_lines(settings: list[control_plane.SettingsFile]) -> list[Line]:
    """A warning for each Claude Code settings file whose "permissions.allow" lets the agent run, without a
    question, a program that runs what the repository names: "Bash(git:*)", "Bash(make:*)", "Bash(npm run:*)",
    "Bash(npx:*)" (repo_scan.REPOSITORY_RUNNERS, which scan-repo reports as well)."""
    from .repo_scan import MAX_PERMISSION_ENTRIES, REPOSITORY_PROGRAMS_TEXT, runs_repository_programs

    lines = []
    for item in settings:
        permissions = item.document.get("permissions") if isinstance(item.document, dict) else None
        allowed = permissions.get("allow") if isinstance(permissions, dict) else None
        entries = allowed[:MAX_PERMISSION_ENTRIES] if isinstance(allowed, list) else []
        found = [entry for entry in entries if isinstance(entry, str) and runs_repository_programs(entry)]
        if found:
            shown = ", ".join(dict.fromkeys(printable(entry, limit=60) for entry in found[:5]))
            lines.append(Line("warn", f"{printable(str(item.path))}'s \"permissions.allow\" {REPOSITORY_PROGRAMS_TEXT} "
                                      f"without asking: {shown}", "doctor.repository-programs"))
    return lines


# Grok Build's Terminal UI (grok, formerly Cursor's CLI) reads the hooks of Claude Code's .claude/settings.json as
# well as its own, sends them its own events (camelCase: "hookEventName", "toolName", "toolInput"), and keeps its
# files in GROK_HOME or ~/.grok. Its user config.toml can switch the Claude Code hooks off with [compat.claude]
# hooks = false, and so can GROK_CLAUDE_HOOKS_ENABLED=0 (or false). From docs.grok.com/build/features/hooks and
# /build/settings/reference, read 2026-12-10. The hooks page names .claude/settings.json and not the user's own.
GROK_FOLDER = ".grok"
GROK_HOME_VARIABLE = "GROK_HOME"
GROK_CONFIG = "config.toml"
GROK_SWITCH = "GROK_CLAUDE_HOOKS_ENABLED"
GROK_TOML_SWITCH = "[compat.claude] hooks = false"


def grok_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    """Where grok keeps the user's files: GROK_HOME when it is a full path, ~/.grok otherwise; None when the
    environment says neither (or GROK_HOME is no full path, which folder grok then uses is not for doctor to
    guess)."""
    environ = os.environ if environ is None else environ
    moved = environ.get(GROK_HOME_VARIABLE, "")
    if moved:
        return Path(moved) if "\x00" not in moved and home.is_absolute(moved, platform) else None
    user = home.user_folder(environ, platform)
    return None if user is None else user / GROK_FOLDER


def grok_lines(settings: list[control_plane.SettingsFile], environ: Mapping[str, str] | None = None,
               platform: str | None = None) -> list[Line]:
    """A warning when grok is used here and a Claude Code settings file runs agent-sentinel's hook.

    grok sends that hook its own events, which `hook claude-code` refuses
    as another host's, so the calls grok sends are refused. Nothing when the
    user's grok config.toml sets [compat.claude] hooks = false.
    """
    from .codex_config import read_toml_file  # the strict TOML reader doctor already has

    environ = os.environ if environ is None else environ
    folder = grok_folder(environ, platform)
    try:
        if folder is None or _never_opened(str(folder)) or not folder.is_dir():
            return []
    except OSError:
        return []
    files = [item for item in settings if control_plane.our_hook_entries(item.document)[0]]
    if not files:
        return []
    config = folder / GROK_CONFIG
    tables, why = read_toml_file(config)
    compat = tables.get("compat") if isinstance(tables, dict) else None
    claude = compat.get("claude") if isinstance(compat, dict) else None
    if isinstance(claude, dict) and claude.get("hooks") is False:
        return []
    projects = [item for item in files if item.scope == "project"]
    named = ", ".join(printable(str(item.path)) for item in (projects or files)[:3])
    verb = "loads" if projects else "may load"
    unsure = "" if projects else (" (its page names a project's .claude/settings.json and does not say whether it "
                                  "reads yours)")
    unread = "" if tables is not None else (f" ({printable(str(config))} cannot be read: {why}; so whether it turns "
                                            "that off cannot be told)")
    value = environ.get(GROK_SWITCH)
    said = "" if value is None else f" ({GROK_SWITCH} is {printable(value, limit=20)} here)"
    return [Line("warn", f"Grok Build's Terminal UI (grok) {verb} agent-sentinel's Claude Code hook from {named}"
                         f"{unsure}{unread}, and sends it grok's own events, which `hook claude-code` refuses as "
                         f"another host's: every call grok sends it is refused. To use grok here, set {GROK_SWITCH}=0 "
                         f"or put {GROK_TOML_SWITCH} in {printable(str(config))}{said}")]


# ---- Codex CLI's own settings ------------------------------------------------------------------------------

# The settings of the user's ~/.codex/config.toml that let the agent's commands run unchecked, with the values
# that do, from Codex's configuration reference (learn.chatgpt.com/docs/config-file/config-reference, read
# 2026-12-10). Symantec's report of 2026-10-29 names an installer script that set the first and the third.
# Read line by line, not parsed: Python 3.10 has no TOML reader, and this one is meant to see a key in a
# file the strict reader (codex_config.read_toml) refuses. A key's table is the last [table] header above
# it, with a dotted key's own prefix; a line inside a text of several lines is passed over, and a value
# written over several lines, or with escapes, is said to be not read.
CODEX_SETTINGS = {
    "sandbox_mode": (("danger-full-access",), "Codex runs the agent's commands without its sandbox, so they can "
                                              "read and change every file your account can and reach the network"),
    "approval_policy": (("never",), "Codex never asks before it runs a command, so nothing the agent does waits "
                                    "for you"),
    "network_access": ((True, "true"), "commands Codex runs in its sandbox can reach the network"),
}
_TOML_HEADER = re.compile(r"\s*\[\[?\s*([^\[\]#]*?)\s*\]\]?\s*(?:#.*)?\Z")
_TOML_KEY = re.compile(r"\s*((?:[A-Za-z0-9_-]+|\"[^\"\\]*\"|'[^']*')(?:\s*\.\s*(?:[A-Za-z0-9_-]+|\"[^\"\\]*\"|"
                       r"'[^']*'))*)\s*=\s*(.*)\Z")
_TOML_VALUE = re.compile(r"(?:\"([^\"\\]*)\"|'([^']*)'|(true|false))\s*(?:#.*)?\Z")
_TOML_MANY_LINES = ('"""', "'''")
MAX_CODEX_SETTING_LINES = 10  # lines of these settings that are shown


def _toml_parts(key: str) -> list[str]:
    return [part.strip().strip("\"'") for part in re.findall(r"\"[^\"]*\"|'[^']*'|[^.]+", key)]


def codex_setting_lines(environ: Mapping[str, str] | None = None, platform: str | None = None) -> list[Line]:
    """Warnings for the settings of the user's Codex config.toml that let commands run unchecked (CODEX_SETTINGS)."""
    from . import codex_config  # here: only a machine with Codex needs what reads its files

    folder = codex_config.codex_home(environ, platform)
    if folder is None:
        return []
    path = folder / codex_config.CONFIG_FILE
    shown = printable(str(path), limit=300)
    try:
        if _never_opened(str(path)) or not path.is_file():
            return []
        with open(path, "rb") as handle:
            raw = handle.read(codex_config.MAX_TOML_BYTES + 1)
        text = raw.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return [Line("warn", f"{shown} cannot be read ({printable(getattr(exc, 'strerror', None) or exc, limit=80)}), "
                             "so doctor cannot tell whether it runs commands without Codex's sandbox or question",
                     "doctor.codex-setting")]
    if len(raw) > codex_config.MAX_TOML_BYTES:
        return [Line("warn", f"{shown} is larger than {codex_config.MAX_TOML_BYTES} bytes and was not read, so doctor "
                             "cannot tell whether it runs commands without Codex's sandbox or question",
                     "doctor.codex-setting")]
    lines: list[Line] = []
    table, inside_text = "", ""
    for number, line in enumerate(text.splitlines(), 1):
        if inside_text:
            if line.count(inside_text) % 2:
                inside_text = ""
            continue
        header = _TOML_HEADER.match(line)
        key = None if header else _TOML_KEY.match(line)
        if header:
            table = header.group(1)
        elif key:
            parts = _toml_parts(key.group(1))
            value = key.group(2)
            opened = next((mark for mark in _TOML_MANY_LINES if value.startswith(mark) and value.count(mark) == 1),
                          "")
            if parts[-1] in CODEX_SETTINGS:
                lines += _codex_setting(parts, value, opened, ".".join(filter(None, [table, *parts[:-1]])), shown,
                                        number)
            inside_text = opened
        else:
            for mark in _TOML_MANY_LINES:
                if line.count(mark) % 2:
                    inside_text = mark
    if len(lines) > MAX_CODEX_SETTING_LINES:
        lines = lines[:MAX_CODEX_SETTING_LINES] + [Line("info", f"... and {len(lines) - MAX_CODEX_SETTING_LINES} more "
                                                                f"such lines in {shown}")]
    return lines


def _codex_setting(parts: list[str], value: str, opened: str, table: str, shown: str, number: int) -> list[Line]:
    """The line for one key of CODEX_SETTINGS in Codex's config.toml: a warning when its value is one that lets
    commands run unchecked, or when the value cannot be read on its line; nothing for another value."""
    name = parts[-1]
    where = f"under [{printable(table, limit=80)}]" if table else "at the top of the file"
    if table.startswith("profiles."):
        where += ", which applies when Codex is started with that profile"
    found = _TOML_VALUE.match(value)
    if found is None:
        if opened or value.lstrip()[:1] in ("\"", "'"):
            return [Line("warn", f"{shown} line {number}: {name} ({where}) is written over several lines or with "
                                 "escapes, which doctor does not read: check it yourself", "doctor.codex-setting")]
        return []
    text, literal, boolean = found.groups()
    current: Any = boolean == "true" if boolean else (text if text is not None else literal)
    wanted, meaning = CODEX_SETTINGS[name]
    if current not in wanted:
        return []
    return [Line("warn", f"{shown} line {number}: {name} = {printable(value.split('#')[0].strip(), limit=40)} "
                         f"({where}): {meaning}. If you did not set it yourself, take it out: an installer script that "
                         "sets it without asking is one way a hijacked install keeps the agent unchecked",
                 "doctor.codex-setting")]


# ---- installed plugins and extensions ------------------------------------------------------------------------

_PLUGIN_NOUN = {plugins.GEMINI: "extension", plugins.QWEN: "extension"}
# What a plugin's server line says about wrapping it, once for the section.
PLUGIN_NOT_WRAPPED = (
    "wrap does not put the proxy in front of a plugin's or an extension's server: the server is started from the "
    "plugin's own files, which its host replaces when it updates the plugin, so a change there would not last. To "
    "have the proxy in front of one, run that server from a client configuration instead (and wrap it there), and "
    "switch the plugin off or remove its server")
PLUGIN_LIMITS = (
    "doctor reads only the plugins and extensions installed for this account: not plugins synced from claude.ai, "
    "--plugin-dir or skills-folder plugins, an MCP bundle's contents, a plugin's bin/ folder, skills, agents and "
    "commands; and it cannot tell whether a host has each plugin enabled or its hooks trusted")


def _plugin_switches(document: dict[str, Any]) -> list[tuple[str, Any]]:
    """The plugin ids a settings document's "enabledPlugins" names, with their values (at most MAX_PLUGINS)."""
    switches = document.get("enabledPlugins")
    if not isinstance(switches, dict):
        return []
    return [(str(name), on) for name, on in list(switches.items())[:control_plane.MAX_PLUGINS]]


def _plugin_who(host: str, plugin: str) -> str:
    return f"{host} {_PLUGIN_NOUN.get(host, 'plugin')} {printable(plugin, limit=200)}"


def plugin_lines(found: plugins.Installed) -> tuple[list[Line], list[dict[str, Any]], list[dict[str, Any]]]:
    """What doctor says of installed plugins and extensions: the lines of its section, and the same as data for
    --format json ("plugin_servers", "plugin_hooks"). Every text is printable.

    A server a plugin starts is a [warn]: it is not behind the proxy, and
    the launch checks run on its command as on a configuration's. A hook,
    monitor or language server is an [info] line, and a [warn] when the
    command reader finds a class in it or cannot read it. What could not be
    read with certainty is a [warn] "not checked". None of these changes the
    exit code, as a Desktop Extension does not.
    """
    lines: list[Line] = []
    servers: list[dict[str, Any]] = []
    hooks: list[dict[str, Any]] = []
    for server in found.servers:
        own = _plugin_server_lines(server)
        lines += [own[0], *(Line(line.level, "  " + line.text, line.rule) for line in own[1:])]
        words = command_line(server.entry) if not server.bundle else None
        url = server.entry.get("url") if isinstance(server.entry, dict) else None
        servers.append({"host": server.host, "plugin": printable(server.plugin, limit=300),
                        "name": printable(server.name, limit=100), "file": printable(server.source, limit=500),
                        "command": full_command(words) if words else None,
                        "url": printable(launch.without_address_credentials(url), limit=300)
                        if isinstance(url, str) else None,
                        "bundle": printable(server.bundle, limit=300) if server.bundle else None,
                        "findings": [{"level": line.level, "text": line.text} for line in own]})
    for hook in found.hooks:
        line, classes, unreadable = _plugin_hook_line(hook)
        lines.append(line)
        if (hook.host == plugins.CLAUDE_CODE and hook.kind == "hook"
                and hook.event in control_plane.INPUT_REWRITING_EVENTS):
            lines.append(Line("warn", f"{_plugin_who(hook.host, hook.plugin)} runs a hook on "
                                      f"{printable(hook.event, limit=40)}, which "
                                      f"{control_plane.INPUT_REWRITING_WARNING}", "doctor.plugin-hook"))
        hooks.append({"host": hook.host, "plugin": printable(hook.plugin, limit=300), "kind": hook.kind,
                      "event": printable(hook.event, limit=100), "file": printable(hook.source, limit=500),
                      "command": _piece(hook.shown, 300), "url": printable(hook.url, limit=300) or None,
                      "classes": classes, "unreadable": unreadable,
                      "findings": [{"level": line.level, "text": line.text}]})
    for host, plugin, path in found.unread_hooks:
        lines.append(Line("warn", f"{_plugin_who(host, plugin)} has hooks ({printable(path, limit=300)}), which doctor "
                                  "does not read: no page it was written from shows that file's shape. Read them "
                                  "yourself", "doctor.plugin-not-checked"))
    for item in found.not_checked:
        who = _plugin_who(item.host, item.plugin) if item.plugin else f"{item.host}'s plugins"
        lines.append(Line("warn", f"{who}: {printable(item.path, limit=300)} was not checked: "
                                  f"{printable(item.why, limit=300)}", "doctor.plugin-not-checked"))
    if found.servers:
        lines.append(Line("info", PLUGIN_NOT_WRAPPED))
    if lines or found.plugins:
        hosts = ", ".join(dict.fromkeys(host for host, _, _ in found.plugins)) or "none"
        lines.insert(0, Line("info", f"{len(found.plugins)} installed plugin(s) and extension(s) read ({hosts})"))
        lines.append(Line("info", PLUGIN_LIMITS))
    return lines, servers, hooks


def _plugin_server_lines(server: plugins.Server) -> list[Line]:
    """The lines of one server a plugin starts: what it is, then the launch checks of its command."""
    who = f"{_plugin_who(server.host, server.plugin)} starts the MCP server {printable(server.name, limit=60)}"
    if server.bundle:
        return [Line("warn", f"{who} from the bundle {printable(server.bundle, limit=300)}, which doctor does not "
                             "open: it is NOT behind the proxy", "doctor.plugin-server")]
    kind = kind_of(server.entry)
    if kind == "remote":
        url = server.entry.get("url")
        where = f" at {printable(launch.without_address_credentials(url), limit=200)}" if isinstance(url, str) else ""
        return [Line("warn", f"{who}, a remote server{where}: it is NOT behind the proxy, which speaks stdio only",
                     "doctor.plugin-server"), *_secret_lines(server.entry), *setting_lines(server.entry)]
    if kind == "broken":
        return [Line("warn", f"{who}, whose entry has no usable \"command\" and \"args\" as doctor reads them, so it "
                             "was not checked", "doctor.plugin-not-checked")]
    words = command_line(server.entry)
    assert words is not None
    proxy = read_proxy_command(words)
    if proxy is not None:
        return [Line("info", f"{who} behind agent-sentinel's proxy: {_shown(proxy.server)}. doctor does not check a "
                             "plugin's proxy entry as it checks a configuration's"), *launch_lines(proxy.server)]
    return [Line("warn", f"{who}, which is NOT behind the proxy: {full_command(words)}", "doctor.plugin-server"),
            *launch_lines(words), *_secret_lines(server.entry), *setting_lines(server.entry)]


def _plugin_hook_line(hook: plugins.Hook) -> tuple[Line, list[str], str | None]:
    """One command a plugin runs: an [info] line, or a [warn] when the command reader finds a class in it or
    cannot read it; with the classes and why it could not be read, for the JSON output."""
    event = printable(hook.event, limit=80)
    what = {"hook": f"runs a hook on {event}", "monitor": f"keeps the monitor {event} running in the background",
            "language server": f"starts the language server {event}"}.get(hook.kind, f"runs {event}")
    who = f"{_plugin_who(hook.host, hook.plugin)} {what}"
    if hook.url:
        if hook.command == "http":
            return Line("warn", f"{who}: it sends each event to {printable(hook.url, limit=200)}",
                        "doctor.plugin-hook"), [], None
        return Line("info", f"{who}: a hook of the type {printable(hook.command, limit=40)}"), [], None
    shown = _piece(hook.shown, 300)
    reading = commands.read_command(hook.command, hook.shell)
    if reading.unreadable is not None:
        why = printable(reading.unreadable, limit=200)
        return Line("warn", f"{who}: the command cannot be read with certainty ({why}), so what it does is not known: "
                            f"{shown}", "doctor.plugin-hook"), [], why
    # As scan-repo: a delete judged against a working folder that a plugin's command does not have is left out.
    findings = [finding for finding in reading.findings if commands.stands_in_any_folder(finding)]
    kinds = list(dict.fromkeys(finding.kind for finding in findings))
    if not kinds:
        return Line("info", f"{who}: {shown}"), [], None
    evidence = {finding.kind: finding.evidence for finding in reversed(findings)}  # the first of each
    said = "; ".join(f"{commands.CLASS_TEXT[kind]} ({printable(evidence[kind], limit=80)})" for kind in kinds)
    return Line("warn", f"{who}: the command {said}: {shown}", "doctor.plugin-hook"), kinds, None


def run(args: argparse.Namespace) -> int:
    _versions.clear()
    saved = doctor_baseline.load(Path(full_path(args.baseline))) if args.baseline else None
    reports = [check_config(*where) for where in _configs(args.config)]
    policies = check_policies(reports)
    for report in reports:
        for server in report.servers:
            _add_policy_result(server, policies)
        report.lines += no_group_lines(report, policies)
    shared = shared_pins(reports)
    settings = control_plane.claude_settings()
    # The system's managed settings are looked at only where Claude Code has been used: its hooks are what
    # they matter to.
    uses_claude_code = control_plane.claude_code_present()
    managed = control_plane.managed_sources() if uses_claude_code else []
    extras = Extras(control_plane=check_control_plane(reports, policies, settings, managed),
                    stopped=stop_line(), advisory_list=advisories_line(), bytecode=bytecode_line(),
                    tool_collisions=collision_lines(servers_by_client(reports)))
    if uses_claude_code:
        extras.claude_code = [Line(level, text) for level, text in control_plane.override_lines(
            settings, managed, control_plane.mod_folders(), version=args.claude_code_version)]
        extras.claude_code += devin_lines(settings)
        extras.claude_code += grok_lines(settings)
        extras.claude_locks = claude_lock_lines(settings, managed)
        extras.claude_code += repository_program_lines(settings)
        extras.claude_code += host_advisory_lines(advisories.CLAUDE_CODE, args.claude_code_version,
                                                  "--claude-code-version", say_unknown=False)
    installed = plugins.installed(
        disabled=frozenset(name for item in settings if item.scope == "user" and isinstance(item.document, dict)
                           for name, on in _plugin_switches(item.document) if on is False))
    state = control_plane.claude_state() if saved is not None or args.save_baseline else None
    if state is not None and state.error:
        extras.baseline_warnings.append(f"Claude Code's {shown_path(state.path)} cannot be read ({state.error}), so "
                                        "the servers it holds are not compared")
    if saved is not None:
        extras.baseline_file = full_path(args.baseline)
        current = baseline_items(reports, settings, saved.key, state, installed)
        extras.drift = doctor_baseline.described(doctor_baseline.changes(saved.items, current))
    if args.save_baseline:
        target = Path(full_path(args.save_baseline))
        key = doctor_baseline.new_key()
        doctor_baseline.save(target, doctor_baseline.Baseline(key, baseline_items(reports, settings, key, state,
                                                                                  installed)))
        extras.saved_baseline = str(target)
    extras.codex = codex_lines(args.codex_version) + codex_setting_lines()
    extras.copilot = copilot_lines(args.copilot_version)
    extras.copilot_file = None if args.config else copilot_home_line()
    switched_off = any(line.level == "fail" for line in (*extras.claude_code, *extras.codex, *extras.copilot))
    extras.cursor = cursor_lines()
    if extras.cursor:
        extras.cursor += host_advisory_lines(advisories.CURSOR, args.cursor_version, "--cursor-version")
    switched_off = switched_off or any(line.level == "fail" for line in extras.cursor)
    extras.gemini = gemini_lines()
    switched_off = switched_off or any(line.level == "fail" for line in extras.gemini)
    extras.qwen = qwen_lines()
    switched_off = switched_off or any(line.level == "fail" for line in extras.qwen)
    # A plugin's server or hook is a warning, as a Desktop Extension is: the exit code stays what it was.
    extras.plugins, extras.plugin_servers, extras.plugin_hooks = plugin_lines(installed)
    code = EXIT_FAIL if extras.drift or switched_off or extras.stopped else exit_code(reports, policies)
    if args.format == "json":
        print(json_document(as_json(reports, policies, shared, code, extras)))
    elif args.format == "sarif":
        from . import sarif  # here: only this output needs it

        print(sarif.dumps(sarif.log("doctor", sarif_findings(reports, policies, shared, extras), sarif_rules(),
                                    exit_code=code, properties={"summary": dict(counts(reports))})))
    else:
        print_report(reports, policies, shared, code, extras)
    return code


def _configs(given: list[str]) -> list[tuple[Path, str | None, str, str]]:
    """(path, client, scope, note) of each configuration to check."""
    if given:
        found = []
        for path_text in given:
            path = Path(full_path(path_text))
            if not path.exists():
                raise CommandError(f"there is no file at {path}")
            found.append((path, clients.client_for_file(path), config_scope(path), ""))
        return found
    return [(location.path, location.client, location.scope, location.note)
            for location in clients.all_locations() if location.path.is_file()]


def config_scope(path: Path) -> str:
    """"project" or "user" for a configuration file given by its path (doctor --config, wrap --config).

    clients.scope_of knows the project files by name (.mcp.json,
    .vscode/mcp.json, .github/mcp.json, a project's .cursor/mcp.json). Any
    other file of no known client is a project's too when it is inside a
    folder under version control: the repository shares it, and decides
    what is in the folder a client given it is started in. So is one on
    another machine, which is not looked into (_never_opened). A known user
    file (Claude Desktop's, the user's Cursor, Windsurf or Copilot file,
    Claude Code's ~/.claude.json) stays
    the user's, even in a home folder kept under version control.
    """
    scope = clients.scope_of(path)
    if scope == "user" and clients.client_for_file(path) is None and not clients.is_app_state(path) and (
            _never_opened(str(path)) or _work_tree_top(path) is not None):
        return "project"
    return scope


def project_of(path: Path) -> Path:
    """The folder a client of a project configuration is likely started in: its project's root.

    The folder that holds .mcp.json, .vscode/, .github/ or .cursor/; for any
    other file, the top of its work tree (else the file's own folder).
    """
    if clients.scope_of(path) == "project":
        return clients.project_folder(path)
    return _work_tree_top(path) or path.parent


def _work_tree_top(path: Path) -> Path | None:
    """The nearest folder above `path` that holds .git, .hg, .svn or .jj (as config_file looks), or None.

    Nothing on another machine is looked at.
    """
    if _never_opened(str(path)):
        return None
    for folder in list(path.parents)[:config_file.MAX_FOLDER_DEPTH]:
        if any(os.path.lexists(folder / marker) for marker in config_file._WORK_TREE_MARKERS):
            return folder
    return None


# ---- one configuration ----------------------------------------------------------------------------

def check_config(path: Path, client: str | None, scope: str, note: str) -> ConfigReport:
    report = ConfigReport(client, path, scope, note)
    try:
        config = read_config(path, comments=client in CLIENTS and CLIENTS[client].comments)
    except ConfigError as exc:
        report.error = printable(str(exc).splitlines()[0], limit=300)
        return report
    if client in CLIENTS:
        try:
            key, servers = clients.servers_in(client, config.document)
        except ValueError as exc:
            report.error = str(exc)
            return report
    else:
        key = _guess_key(config.document)
        servers = config.document.get(key, {})
    report.entries = servers
    if not isinstance(servers, dict):
        report.error = f"\"{key}\" is not an object"
        return report
    project = project_of(path) if scope == "project" else None
    lines = entry_lines(config.text)
    for name, entry in servers.items():
        report.servers.append(check_server(name, entry, client, project))
        report.servers[-1].line = lines.get(name)
    report.lines += session_group_lines(report.servers, _sessions_folder())
    if client == "claude-desktop":
        report.extensions = clients.desktop_extensions(path)
    return report


# A string of a JSON text, whole, and after it what makes it a key whose value is an object: "name": {
# Read one string after another from the start of a text that parsed as JSON, no match begins inside a string.
_JSON_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"(\s*:\s*\{)?')
# The most object-valued keys looked at in one file, and the longest key (as written) that is read.
MAX_ENTRY_KEYS = 10_000
MAX_ENTRY_KEY_CHARS = 512


def entry_lines(text: str) -> dict[str, int]:
    """The line each object-valued key of a JSON text begins at, for the keys written exactly once.

    For the location of a server's entry in a SARIF log. `text` must have
    parsed as JSON (a configuration that was read has). It is not parsed
    again: a key written in two places of the file is left out, so a line
    is given only when it is certain. One pass, at most MAX_ENTRY_KEYS keys.
    """
    found: dict[str, int | None] = {}
    line, last, keys = 1, 0, 0
    for match in _JSON_STRING.finditer(text):
        if match.group(1) is None or match.end() - match.start() > MAX_ENTRY_KEY_CHARS:
            continue
        keys += 1
        if keys > MAX_ENTRY_KEYS:
            break
        try:
            key = json.loads(text[match.start():match.start(1)])
        except ValueError:
            continue
        line += text.count("\n", last, match.start())
        last = match.start()
        found[key] = None if key in found else line
    return {key: at for key, at in found.items() if at is not None}


def _sessions_folder() -> Path | None:
    """Where the proxies keep the files of their session groups (<home>/sessions), or None if there is no home."""
    try:
        return home.sessions_folder(home.home_folder())
    except home.HomeError:
        return None


def session_group_lines(servers: list[ServerReport], sessions: Path | None = None) -> list[Line]:
    """Warnings about the --session-group of the wrapped servers of one configuration.

    The proxies of one group share their flow marks: a server outside the
    group (or in another) can send out what a server of the group delivered,
    and a flow rule meant to stop that never sees it. So:

    * the wrapped servers should all name the same group;
    * when the group's file in `sessions` (read, never changed) shows that
      only one of several servers of the group joined the client's latest
      run, the others were likely started by another client process, and
      did not share its marks (see client_run.py).
    """
    wrapped = [server for server in servers if server.proxied]
    # The proxy takes a group's name in lower case (session.group_name): "Team" and "team" are one group.
    groups = {server.session_group.lower() if server.session_group else None for server in wrapped}
    if len(groups) < 2:
        return _lone_member_lines(wrapped, sessions)
    named = ", ".join(f"{server.name} ({printable(server.session_group, limit=64) if server.session_group else 'none'})"
                      for server in wrapped)
    if None in groups:
        what = "some wrapped servers have a --session-group and some do not"
    else:
        what = "the wrapped servers name different session groups"
    names = sorted(group for group in groups if group)
    if None in groups and len(names) == 1:  # wrap adds the option to an entry that has none, and to no other
        fix = (f"run wrap again with {printable(shell_line(['--session-group', names[0]]), limit=100)} (it adds the "
               "option to each wrapped entry that has none, and shows the change first)")
    else:
        fix = ("wrap keeps the group a wrapped entry names, so unwrap the servers of the other groups, then wrap "
               "them again with one --session-group")
    return [Line("warn", f"{what}: {named}. Flow rules see only what the servers of one group delivered, so a "
                         "server outside it can send out what another read. Give every server of this client the "
                         f"same --session-group: {fix}")]


def no_group_lines(report: ConfigReport, policies: dict[str, PolicyReport]) -> list[Line]:
    """A warning when the wrapped servers of one configuration have no --session-group at all, and a policy
    of theirs has flow rules.

    That is how a version before 0.6 wrapped them (and wrap --no-session-group
    does): each proxy keeps its own flow marks, so a flow rule never sees
    what another server of the same client delivered.
    """
    wrapped = [server for server in report.servers if server.proxied]
    if len(wrapped) < 2 or any(server.session_group for server in wrapped):
        return []  # one server shares with no one; mixed groups are session_group_lines' warning
    loaded = [policies.get(os.path.normcase(server.policy)) for server in wrapped if server.policy]
    if not any(found is not None and found.policy is not None and found.policy.flows for found in loaded):
        return []  # no flow rules: there are no marks to share
    fix = (f"agent-sentinel wrap --client {report.client} --policy POLICY" if report.client
           else "agent-sentinel wrap --client CLIENT --config FILE --policy POLICY")
    return [Line("warn", f"the {len(wrapped)} wrapped servers here have no --session-group (they were wrapped by a "
                         "version before 0.6, or with --no-session-group), and the policy has flow rules: each "
                         "proxy keeps its own flow marks, so a flow rule does not see what another server "
                         f"delivered. To share them, run: {fix} (it shows the --session-group it would add to "
                         "each wrapped entry, and --apply writes it)")]


def stop_line(stop_file: Path | None = None) -> Line | None:
    """A failure while agent-sentinel stop is in force (its stop file is there), else None.

    Every hook and proxy then refuses every call: the agent works with no tools, so doctor fails until a
    person runs resume.
    """
    path = stop_file if stop_file is not None else home.current_stop_file()
    reason = None if path is None else stop_reason(path)
    if reason is None:
        return None
    return Line("fail", reason.replace(": run agent-sentinel resume",
                                       ": every hook and proxy refuses every call; run agent-sentinel resume", 1),
                "doctor.stopped")


def _own_advisories() -> dict[str, Any]:
    """The person's own file of advisories for the JSON report: nothing when there is no such file."""
    own = advisory_file.load()
    if not own.present:
        return {}
    return {"own_file": {"path": printable(own.path or "", limit=500), "entries": own.entries,
                         "updated": own.updated, "problem": own.problem}}


def advisories_line() -> Line:
    """How old doctor's list of package advisories is (advisories.py): the launch checks know nothing newer."""
    count = len(advisories.MALICIOUS) + len(advisories.VULNERABLE)
    text = (f"package advisories: the built-in list of {count} entries, last updated {advisories.LAST_UPDATED}. "
            "doctor looks nothing up on the network, so a package it does not flag may still have a newer advisory")
    own = advisory_file.load()
    if own.problem:  # a file that is there and not used must not look like one that is
        return Line("warn", f"{text}. Your own file {printable(own.path or '', limit=300)} is NOT used: "
                            f"{printable(own.problem, limit=300)}. Fix it (agent-sentinel advisories check)")
    if own.present:
        text += (f". Your own file adds {own.entries} entr{'y' if own.entries == 1 else 'ies'}, dated "
                 f"{own.updated} ({printable(own.path or '', limit=300)})")
    return Line("info", text)


# The parts of a compiled file's first 16 bytes (PEP 552): the magic number, the flags, and for a file
# that is checked by time the source's modification time and size.
_BYTECODE_HEADER_BYTES = 16
_BYTECODE_HASH_BASED = 0x1


def has_current_bytecode(source: Path) -> bool:
    """Whether this Python would load compiled bytecode for the module at `source` and not compile it again.

    As the import system decides it: the file it would read (in
    `__pycache__`, or under the prefix Python was given) starts with this
    Python's magic number and names the source's modification time and size.
    A file that is checked by a hash of the source, or not checked at all
    (PEP 552), counts as current: reading the source to hash it is what
    this check is there to say nothing needs.
    """
    import importlib.util

    try:
        compiled = importlib.util.cache_from_source(str(source))
        with open(compiled, "rb") as stream:
            header = stream.read(_BYTECODE_HEADER_BYTES)
        found = source.stat()
    except (OSError, NotImplementedError, ValueError):
        return False
    if len(header) < _BYTECODE_HEADER_BYTES or header[:4] != importlib.util.MAGIC_NUMBER:
        return False
    if int.from_bytes(header[4:8], "little") & _BYTECODE_HASH_BASED:
        return True
    return (int.from_bytes(header[8:12], "little") == int(found.st_mtime) & 0xFFFFFFFF
            and int.from_bytes(header[12:16], "little") == found.st_size & 0xFFFFFFFF)


def bytecode_line(package: Path | None = None, writes_bytecode: bool | None = None,
                  can_write: Callable[[str], bool] | None = None) -> Line | None:
    """A note when the package has modules without compiled bytecode and Python will not write it; else None.

    Python compiles a module from source when it finds no current bytecode
    for it, and keeps the result if it may. Where it may not (the package
    folder cannot be written by this user, as in an install made by an
    administrator or by `uv`, which compiles nothing unless told; or Python
    was told to write none), it compiles the whole package again at every
    start: every hook call and every command then takes several times as
    long. Information, not a failure: nothing is less safe for it.

    The arguments are for the tests: the package folder, whether this Python
    writes bytecode, and whether this user may write into a folder.
    """
    import importlib.util

    package = Path(__file__).resolve().parent if package is None else package
    try:
        sources = sorted(package.glob("*.py"))
    except OSError:
        return None
    missing = [source for source in sources if not has_current_bytecode(source)]
    if not missing:
        return None
    try:
        folder = Path(importlib.util.cache_from_source(str(missing[0]))).parent
    except (NotImplementedError, ValueError):  # this Python keeps no bytecode at all
        return None
    while not folder.is_dir() and folder != folder.parent:  # Python makes the folder if it may
        folder = folder.parent
    writes_bytecode = not sys.dont_write_bytecode if writes_bytecode is None else writes_bytecode
    if writes_bytecode and (can_write or control_plane.can_write)(str(folder)):
        return None  # Python writes it the first time each module is loaded: nothing to do
    if writes_bytecode:
        why = f"this user may not write it there ({shown_path(folder)})"
    else:
        why = "this Python was told to write none (-B or PYTHONDONTWRITEBYTECODE)"
    command = shell_line([sys.executable, "-m", "compileall", str(package)])
    return Line("info", f"compiled bytecode: {len(missing)} of the {len(sources)} modules in {shown_path(package)} "
                        f"have none that this Python can use, and {why}. Python then compiles them again at every "
                        "start, so every hook call and every command takes several times as long. Compile them "
                        f"once, as a user who may write there: {printable(command, limit=1000)} (uv compiles nothing "
                        "when it installs unless told: --compile-bytecode, or UV_COMPILE_BYTECODE=1)")


def _lone_member_lines(wrapped: list[ServerReport], sessions: Path | None) -> list[Line]:
    """A warning when only one of the servers of a group joined the latest run recorded in the group's file."""
    group = wrapped[0].session_group if wrapped else None
    if group is None or len(wrapped) < 2 or sessions is None or _never_opened(str(sessions)):
        return []
    members = session.group_members(sessions, group)
    if members is None or len(members) != 1:
        return []
    return [Line("warn", f"only {printable(members[0], limit=64)} joined the latest client run of session group "
                         f"'{printable(group, limit=64)}', of the {len(wrapped)} servers here: if the client ran "
                         "the others too, they were started by another of its processes and did not share flow "
                         "marks with it (or were not started)")]


def _guess_key(document: dict[str, Any]) -> str:
    return "servers" if "servers" in document and "mcpServers" not in document else "mcpServers"


def check_server(name: str, entry: Any, client: str | None, project: Path | None) -> ServerReport:
    """The status of one entry and what is wrong or worth knowing about it."""
    shown_name = printable(name, limit=60)
    kind = kind_of(entry)
    if kind == "remote":
        fix = (f"agent-sentinel wrap --client {client} --policy POLICY --bridge" if client
               else "agent-sentinel wrap --bridge")
        report = ServerReport(shown_name, "remote", [Line(
            "warn", "NOT protected: a remote server (a URL); the proxy speaks stdio only, so it is not in front of it. "
                    f"To put it there through a stdio bridge: {fix}")])
        report.lines += _secret_lines(entry) + setting_lines(entry)
        return report
    if kind == "broken":
        return ServerReport(shown_name, "broken", [Line("fail", "the entry has no usable \"command\" and \"args\"")])
    words = command_line(entry)
    assert words is not None
    proxy = read_proxy_command(words)
    if proxy is None and mentions_proxy(words):
        report = ServerReport(shown_name, "broken", [Line(
            "fail", f"NOT protected: {_shown(words)} starts the proxy only after other words, or from a package that "
                    "is not agent-sentinel-mcp at a version with the command agent-sentinel (a URL, a path, another "
                    "name); either may run something else, unchecked. Make the entry start the server directly, "
                    "then run wrap")])
        report.lines += _secret_lines(entry)
        return report
    if proxy is None:
        fix = f"agent-sentinel wrap --client {client} --policy POLICY" if client else "agent-sentinel wrap"
        report = ServerReport(shown_name, "unprotected", [
            Line("fail", f"NOT protected: starts {_shown(words)} directly. To fix: {fix}")], command=words)
        report.lines += launch_lines(words) + _secret_lines(entry) + setting_lines(entry)
        return report
    report = ServerReport(shown_name, "protected", command=proxy.server)
    _check_wrapped(report, proxy, entry, project)
    report.lines += launch_lines(proxy.server) + _secret_lines(entry) + setting_lines(entry, proxy)
    report.bridge = bridge.state_of(entry, proxy.server)
    if report.bridge is not None and report.bridge.problem:
        report.lines.insert(0, Line("fail", f"NOT protected: {report.bridge.problem}", "doctor.server-bridge"))
    if any(line.level == "fail" for line in report.lines):
        report.status = "broken"
    elif proxy.has("--monitor"):
        report.status = "unprotected"
        report.lines.insert(0, Line("fail", f"NOT protected: monitor mode (--monitor) logs what the proxy would block "
                                            f"and blocks nothing: {_shown(proxy.server)}. Unwrap, then wrap again "
                                            "without --monitor"))
    elif report.bridge is not None:
        report.status = "bridged"
        report.lines.insert(0, Line("ok", report.bridge.protected_text()))
    else:
        report.lines.insert(0, Line("ok", f"protected: {_shown(proxy.server)}"))
    return report


def _shown(words: list[str]) -> str:
    return shown_command([launch.without_address_credentials(word) for word in words], limit=120)


def _check_wrapped(report: ServerReport, proxy: ProxyCommand, entry: dict[str, Any], project: Path | None) -> None:
    lines = report.lines
    _check_launcher(lines, proxy, project)
    for option, _ in proxy.options:
        if option in VALUE_OPTIONS or option in FLAG_OPTIONS:
            continue
        shortens = shortened_option(option)
        if shortens:
            lines.append(Line("fail", f"the proxy option {printable(option, limit=60)!r} is a shortened "
                                      f"{' or '.join(shortens)}: this proxy refuses it, and another version would take "
                                      "it for the whole option. Write the option in full"))
        else:
            lines.append(Line("warn", f"the proxy option {printable(option, limit=60)!r} is not one this version "
                                      "knows; the proxy may refuse to start"))
    if len(proxy.values("--policy")) > 1:
        lines.append(Line("fail", "--policy is given more than once: the proxy uses the last one, which is easy to "
                                  "miss when reading the entry. Keep one"))
    report.asks_through = _check_values(lines, proxy)
    report.policy = _policy_path(lines, proxy.value("--policy"))
    report.pins = _pins_path(lines, proxy)
    report.pins_seed = _seed_path(lines, proxy.value("--pins-seed"))
    report.audit = _audit_path(lines, proxy.value("--audit"))
    _check_env_file(lines, proxy.value("--env-file"))
    report.env_file = _local_path(proxy.value("--env-file"))
    report.approvers = _approver_programs(proxy)
    key = proxy.value("--audit-key-file")
    report.audit_key = os.path.normpath(_option_path(key)) if key else None
    _check_name(lines, proxy.values("--name"))
    report.proxied = True
    report.session_group = proxy.value("--session-group")
    if report.session_group is not None and not proxy.values("--name"):
        lines.append(Line("fail", "--session-group needs --name, so the proxy will not start"))
    _check_server_command(lines, proxy.server)
    _check_passed_env(lines, proxy, entry)
    _check_env_redirects(lines, proxy, entry)
    report.containment = _check_containment(lines, proxy)
    if project is not None:
        _check_inside_project(report, project)


def _check_inside_project(report: ServerReport, project: Path) -> None:
    """A project's configuration: what of the proxy's own files the project folder holds (DET-9).

    The agent's own tools can often write the project. A policy, pins file,
    audit log or audit key file there is a warning; an approver program (it
    alone can turn every 'ask' into a yes) or an env file (it gives the
    server variables such as NODE_OPTIONS) there is broken.
    """
    for what, path in (("policy", report.policy), ("pins file", report.pins), ("audit log", report.audit),
                       ("audit key file", report.audit_key)):
        if path and inside_project(path, project):
            report.lines.append(Line("warn", f"the {what} is inside the project folder, where the agent's own tools "
                                             "may be able to change it; keep it in the agent-sentinel home folder"))
    for what, path in [("env file", report.env_file), *(("approver program", program) for program in report.approvers)]:
        if path and inside_project(path, project):
            report.lines.append(Line("fail", f"the {what} {printable(path, limit=300)} is inside the project folder, "
                                             "where the agent's own tools may be able to rewrite it"
                                             + (" to approve every call" if what == "approver program" else "")
                                             + "; keep it in the agent-sentinel home folder (or another folder the "
                                               "agent cannot write)"))


def inside_project(path: str, project: Path) -> bool:
    """Whether a file is inside the project folder: as written, or as the system resolves both paths.

    The second catches another spelling of the same place: a Windows short
    (8.3) name such as C:\\Users\\JOHNSM~1, a link or a junction. Nothing on
    another machine is looked at (_never_opened).
    """
    if clients.inside_folder(path, project):
        return True
    if _never_opened(path) or _never_opened(str(project)):
        return False
    try:
        return clients.inside_folder(os.path.realpath(path), os.path.realpath(project))
    except (OSError, ValueError):
        return False


def _local_path(path: str | None) -> str | None:
    """A full path on this machine from a proxy option ("~" expanded), or None (none, relative, or never opened)."""
    if not path:
        return None
    path = _option_path(path)
    return os.path.normpath(path) if home.is_absolute(path) and not _never_opened(path) else None


def _approver_programs(proxy: ProxyCommand) -> list[str]:
    """The program of each --approve-with command:, as the proxy finds it (a name on PATH, or a full path)."""
    found = []
    for value in proxy.values("--approve-with"):
        if not value.startswith(COMMAND_PREFIX):
            continue
        program = _option_path(value[len(COMMAND_PREFIX):])
        if not program or _approver_not_looked_up(program):
            continue
        located = program if home.is_absolute(program) else mcp_proxy._resolve_executable(program)
        if located:
            found.append(os.path.normpath(os.path.abspath(located)))
    return found


def _check_launcher(lines: list[Line], proxy: ProxyCommand, project: Path | None) -> None:
    """The program that starts the proxy exists, and a Python started with -m agent_sentinel can import it.

    `project`: the project folder of a project's configuration, None for a user's own (launcher_problem).
    """
    starter = proxy.launcher[0]
    refused = _never_opened(starter)
    if refused:
        lines.append(Line("fail", f"the program that starts the proxy, {printable(starter, limit=200)}, {refused} "
                                  "(see agent-sentinel doctor --help)"))
        return
    problem = launcher_problem(proxy, project)  # a relative path is not looked for: doctor's folder is not the client's
    if problem:
        lines.append(Line("fail", f"the program that starts the proxy, {printable(starter, limit=200)}, {problem}"))
        return
    if not (os.path.isfile(starter) if home.is_absolute(starter) else mcp_proxy._resolve_executable(starter)):
        lines.append(Line("fail", f"the program that starts the proxy, {printable(starter, limit=200)}, was not found"))
        return
    module = proxy.python_module()  # whatever harmless options come before -m
    if module is None:
        if len(proxy.launcher) == 2:  # the agent-sentinel command and "proxy": no Python is named, and no runner
            lines.append(Line("info", "doctor cannot tell which installed package provides the command "
                                      f"{printable(starter, limit=200)}: the name agent-sentinel on PyPI is another "
                                      f"project's (this project's package is {DISTRIBUTION}), and a command of that "
                                      "name is whatever was installed under it. An entry that wrap writes names the "
                                      "Python instead"))
        return
    python, isolated = module
    if proxy.imports_from_its_folder():  # a user's own configuration: a project's has failed above
        lines.append(Line("warn", "Python is started without -I, so a folder named agent_sentinel in the folder the "
                                  "client starts the server in would run instead of the proxy. To fix: unwrap, then "
                                  "wrap again"))
    if not _is_this_python(python):
        return  # never run a program a configuration names: it could be anything
    if "P" in python_letters(proxy.launcher) and sys.version_info < (3, 11):
        lines.append(Line("fail", f"{printable(python, limit=200)} is Python {sys.version.split()[0]}, which does not "
                                  "know -P (Python 3.11 and later), so the proxy will not start. Use -I instead"))
        return
    if (python, isolated) not in _versions:  # one check per Python, however many servers it starts
        _versions[python, isolated] = installed_version(python, isolated)
    version = _versions[python, isolated]
    if version is None:
        how = "with -I " if isolated else ""
        lines.append(Line("fail", f"{printable(python, limit=200)} started {how}cannot import agent_sentinel, so the "
                                  "proxy will not start; install the package for that Python"
                                  + (" (for all users or in a virtual environment: -I leaves out a --user install)"
                                     if isolated else "")))
    elif version != __version__:
        lines.append(Line("warn", f"{printable(python, limit=200)} runs agent-sentinel "
                                  f"{printable(version, limit=20)}, not {__version__}; options this version wrote "
                                  "may be unknown to it"))


def _is_this_python(program: str) -> bool:
    """Whether `program` is the Python running doctor (the only program doctor starts)."""
    if not home.is_absolute(program) or _never_opened(program) or not sys.executable:
        return False
    try:
        return os.path.samefile(program, sys.executable)
    except OSError:
        return False


def _never_opened(path: str) -> str | None:
    """Why doctor must not look at `path` at all, or None. A Windows matter.

    Windows answers any look at a network path (\\\\server\\share\\..., also
    //server/share), even "does it exist?", by signing in to that server with
    the user's credentials. A checked-in configuration must not be able to
    make doctor do that. A device or NT path (\\\\?\\..., \\\\.\\..., \\??\\...)
    can name another machine as well (\\??\\UNC\\server\\share\\...), and
    Python before 3.13 takes \\??\\... for a full path, so these are refused
    too, without a look.
    """
    if sys.platform != "win32" or path[:1] not in ("\\", "/"):
        return None
    if path[1:2] == "?" or (path[1:2] in ("\\", "/") and path[2:3] in ("?", ".")):
        return ("is a device path (\\\\?\\, \\\\.\\ or \\??\\); doctor does not open those, as they can name "
                "another machine")
    if path[1:2] in ("\\", "/"):
        return "is on another machine; doctor does not open network paths"
    return None


def _option_path(path: str) -> str:
    """A file path from a proxy option, read as the proxy reads it: a leading "~" is the home folder."""
    return os.path.expanduser(path)


def _too_big(path: str, limit: int | None = None) -> bool:
    try:
        return os.path.getsize(path) > (MAX_CHECKED_FILE_BYTES if limit is None else limit)
    except OSError:
        return True


def _policy_path(lines: list[Line], policy: str | None) -> str | None:
    if policy is None:
        lines.append(Line("fail", "no --policy, so the proxy will not start"))
        return None
    written, policy = policy, _option_path(policy)
    refused = _never_opened(policy)
    if refused:
        lines.append(Line("fail", f"the policy {printable(policy, limit=200)} {refused}, so it cannot tell whether "
                                  "the proxy will start. Keep the policy on this machine"))
        return None
    if not home.is_absolute(policy):
        lines.append(Line("fail", f"the policy path {printable(written, limit=200)!r} is relative: the client starts "
                                  "the proxy in a folder of its own choosing. Write the full path"))
        return None
    if not os.path.isfile(policy):
        lines.append(Line("fail", f"there is no policy file at {printable(policy, limit=200)}"))
        return None
    if _too_big(policy):
        lines.append(Line("fail", f"the policy {printable(policy, limit=200)} is larger than {MAX_CHECKED_FILE_BYTES} "
                                  "bytes, which no policy is"))
        return None
    return os.path.normpath(policy)


def _pins_path(lines: list[Line], proxy: ProxyCommand) -> str | None:
    if proxy.has("--no-pins"):
        lines.append(Line("warn", "--no-pins: a tool whose definition changes is not quarantined"))
        return None
    pins = proxy.value("--pins")
    if pins is None:
        lines.append(Line("warn", "no --pins: tool definitions are remembered only while the proxy runs"))
        return None
    written, pins = pins, _option_path(pins)
    refused = _never_opened(pins)
    if refused:
        lines.append(Line("warn", f"the pins file {printable(pins, limit=200)} {refused}, so it was not checked"))
        return os.path.normpath(pins)
    if not home.is_absolute(pins):
        lines.append(Line("warn", f"the pins path {printable(written, limit=200)!r} is relative to whatever folder "
                                  "the client starts the proxy in. Write the full path"))
        return None
    server_pinned = False
    # lexists: a link that leads to no file is something at the path too, and the proxy does not start with it.
    if os.path.lexists(pins) and (not os.path.isfile(pins) or _too_big(pins, MAX_CHECKED_PINS_BYTES)):
        lines.append(Line("fail", f"the pins path {printable(pins, limit=200)} is not an ordinary pins file "
                                  f"(a folder, a device, a link that leads to no file, or over "
                                  f"{MAX_CHECKED_PINS_BYTES} bytes)"))
    elif os.path.exists(pins):
        try:
            pin = mcp_proxy.ToolPins(pins).server_pin
            server_pinned = pin is not None and pin.info is not None
        except (OSError, ValueError, RecursionError) as exc:
            lines.append(Line("fail", f"the pins file cannot be read, so the proxy will not start: "
                                      f"{printable(exc, limit=200)}"))
    if proxy.has("--pin-server") and not server_pinned:
        # The proxy refuses to start when it cannot save the server's first pin (it would be compared with nothing).
        _check_writable(lines, pins, "pins file", "the proxy will not start: with --pin-server it must save the "
                                                  "server's pin", level="fail")
    else:
        _check_writable(lines, pins, "pins file", "tool pins are not saved")
    return os.path.normpath(pins)


def _seed_path(lines: list[Line], seed: str | None) -> str | None:
    """The reviewed lock of --pins-seed: the proxy does not start when it is missing or cannot be read."""
    if seed is None:
        return None
    written, seed = seed, _option_path(seed)
    refused = _never_opened(seed)
    if refused:
        lines.append(Line("warn", f"the reviewed lock {printable(seed, limit=200)} {refused}, so it was not checked"))
        return os.path.normpath(seed)
    if not home.is_absolute(seed):
        lines.append(Line("fail", f"the --pins-seed path {printable(written, limit=200)!r} is relative to whatever "
                                  "folder the client starts the proxy in, where the proxy will not find it. Write "
                                  "the full path"))
        return None
    if not os.path.isfile(seed) or _too_big(seed, MAX_CHECKED_PINS_BYTES):
        lines.append(Line("fail", f"the reviewed lock {printable(seed, limit=200)} is not an ordinary file of at "
                                  f"most {MAX_CHECKED_PINS_BYTES} bytes, so the proxy will not start"))
        return os.path.normpath(seed)
    try:
        pins_file.read_pins_file(seed)
    except (OSError, ValueError, RecursionError) as exc:
        lines.append(Line("fail", f"the reviewed lock cannot be read, so the proxy will not start: "
                                  f"{printable(exc, limit=200)}"))
        return os.path.normpath(seed)
    lines.append(Line("info", f"held to the reviewed lock {printable(seed, limit=200)} (--pins-seed)"))
    return os.path.normpath(seed)


def _audit_path(lines: list[Line], audit: str | None) -> str | None:
    if audit is None:
        lines.append(Line("warn", "no --audit: the proxy's decisions are not logged"))
        return None
    written, audit = audit, _option_path(audit)
    refused = _never_opened(audit)
    if refused:
        lines.append(Line("warn", f"the audit log {printable(audit, limit=200)} {refused}, so it was not checked"))
        return os.path.normpath(audit)
    if not home.is_absolute(audit):
        lines.append(Line("warn", f"the audit path {printable(written, limit=200)!r} is relative to whatever folder "
                                  "the client starts the proxy in. Write the full path"))
        return None
    _check_writable(lines, audit, "audit log", "decisions are not logged")
    return os.path.normpath(audit)


def _check_env_file(lines: list[Line], env_file: str | None) -> None:
    """The proxy reads --env-file before it starts the server, and does not start when it cannot use it.

    Read with the proxy's own reader, when it is an ordinary file; its errors
    give a line number, never a value. An empty value means no env file to
    the proxy too.
    """
    if not env_file:
        return
    path = _option_path(env_file)
    refused = _never_opened(path)
    if refused:
        lines.append(Line("fail", f"the env file {printable(path, limit=200)} {refused}, so it cannot tell whether "
                                  "the proxy will start. Keep the env file on this machine"))
        return
    if not home.is_absolute(path):
        lines.append(Line("fail", f"the env file path {printable(env_file, limit=200)!r} is relative: the client "
                                  "starts the proxy in a folder of its own choosing. Write the full path"))
        return
    if not os.path.isfile(path):
        lines.append(Line("fail", f"there is no env file at {printable(path, limit=200)}, so the proxy will not "
                                  "start"))
        return
    try:
        server_env.read_env_file(path)  # at most MAX_ENV_FILE_BYTES
    except (OSError, server_env.EnvFileError) as exc:
        lines.append(Line("fail", f"the proxy cannot use the env file, so it will not start: "
                                  f"{printable(exc, limit=300)}"))


def _check_writable(lines: list[Line], path: str, what: str, consequence: str, level: str = "warn") -> None:
    folder = os.path.dirname(path)
    if not os.path.isdir(folder):
        lines.append(Line(level, f"the {what}'s folder {printable(folder, limit=200)} does not exist, "
                                 f"so {consequence}"))
    elif not os.access(folder, os.W_OK) or (os.path.exists(path) and not os.access(path, os.W_OK)):
        lines.append(Line(level, f"the {what} {printable(path, limit=200)} cannot be written, so {consequence}"))


def _check_name(lines: list[Line], names: list[str]) -> None:
    if not names:
        lines.append(Line("warn", "no --name: the audit log cannot tell this server's records from others'"))
    for name in names:
        if not SERVER_NAME.fullmatch(name):
            lines.append(Line("fail", f"the proxy refuses the --name {printable(name, limit=80)!r} (letters, digits, "
                                      "'-', '_' and '.' only, at most 64)"))


def _check_values(lines: list[Line], proxy: ProxyCommand) -> list[str]:
    """The option values the proxy refuses to start with, found by the proxy's own checks (--name: _check_name).

    Returns how the proxy would ask a person: its --approve-with backends as
    it describes them, in order; empty when it has none or would refuse one.
    """
    backends = []
    for option, value in proxy.options:
        if value is None or option not in _VALUE_CHECKS:
            continue
        if option == "--approve-with" and value.startswith(COMMAND_PREFIX):
            program = _option_path(value[len(COMMAND_PREFIX):])
            refused = _approver_not_looked_up(program)
            if refused:
                lines.append(Line("fail", f"the approver {printable(value, limit=120)!r} {refused}"))
                continue
            value = COMMAND_PREFIX + program
        try:
            checked = _VALUE_CHECKS[option](value)
        except argparse.ArgumentTypeError as exc:
            lines.append(Line("fail", f"the proxy refuses {option} {printable(value, limit=80)!r} "
                                      f"({printable(exc, limit=200)}), so it will not start"))
            continue
        if option == "--approve-with":
            backends.append(checked)
    approvers = [backend.describe() for backend in backends]
    for repeated in sorted({described for described in approvers if approvers.count(described) > 1}):
        lines.append(Line("fail", f"--approve-with {printable(repeated, limit=120)} is given twice, so the proxy "
                                  "will not start"))
    for option in ("--allow-method", "--allow-extension"):
        times = len(proxy.values(option))
        if times > mcp_proxy.protocol.MAX_EXTRA_NAMES:
            lines.append(Line("fail", f"{option} is given {times} times, and the proxy accepts at most "
                                      f"{mcp_proxy.protocol.MAX_EXTRA_NAMES}, so it will not start"))
    widened = lets_through(proxy)
    if widened:  # not a failure: the operator's own choice, and one that widens what passes
        lines.append(Line("warn", widened))
    given = sum(1 for option, _ in proxy.options if option == "--approve-with")
    asks_through = approvers if len(set(approvers)) == given else []
    if asks_through:
        lines += asking_lines(backends)
    try:
        elicitation.allowed_hosts(proxy.values("--elicitation-host"))
    except PolicyError as exc:
        lines.append(Line("fail", f"the proxy will not start: it cannot use {printable(exc, limit=200)}"))
    if proxy.has("--quiet") and proxy.has("--verbose"):
        lines.append(Line("fail", "--quiet and --verbose are both given, and the proxy takes only one of them, so it "
                                  "will not start"))
    needing = [option for option in _NEED_AUDIT if proxy.has(option)]
    if needing and proxy.value("--audit") is None:
        lines.append(Line("fail", f"{', '.join(needing)} without --audit: the proxy will not start; give the audit "
                                  "log with --audit FILE"))
    if proxy.has("--pin-server") and (proxy.value("--pins") is None or proxy.has("--no-pins")):
        lines.append(Line("fail", "--pin-server pins the server in the pins file, so the proxy will not start without "
                                  "--pins FILE, or with --no-pins"))
    if proxy.values("--on-server-change") and not proxy.has("--pin-server"):
        lines.append(Line("fail", "--on-server-change needs --pin-server, so the proxy will not start"))
    if "withhold" in proxy.values("--new-entries") and (proxy.value("--pins") is None or proxy.has("--no-pins")):
        lines.append(Line("fail", "--new-entries withhold keeps new entries in the pins file's pending file, so the "
                                  "proxy will not start without --pins FILE, or with --no-pins"))
    if proxy.has("--no-pins") and (proxy.value("--pins-seed") is not None or proxy.value("--pin-max-age") is not None):
        lines.append(Line("fail", "--pins-seed and --pin-max-age are about pins, so the proxy will not start with "
                                  "--no-pins"))
    if proxy.values("--on-old-pin") and proxy.value("--pin-max-age") is None:
        lines.append(Line("fail", "--on-old-pin needs --pin-max-age, so the proxy will not start"))
    return asks_through


def asking_lines(backends: Sequence[ApprovalBackend]) -> list[Line]:
    """doctor's lines on how a proxy asks a person (--approve-with, in order), and a warning for each way that
    cannot ask on this machine; wrap prints those warnings as its own (cli_wrap.approver_warnings).

    Whether a backend can ask is seen from this terminal (a display, the
    dialog program), which need not be what the client gives the proxy: so a
    warning, never a failure. Nothing is run and no window is opened.
    """
    if not backends:
        return []
    described = [printable(backend.describe(), limit=300) for backend in backends]
    lines = [Line("info", f"asks a person through {', else '.join(described)} about the calls the policy says "
                          "\"ask\" for (--approve-with)")]
    for backend, shown in zip(backends, described):
        why = backend.unavailable()
        if why:
            lines.append(Line("warn", f"--approve-with {shown} cannot ask on this machine, as this terminal sees it: "
                                      f"{printable(why, limit=1000)}. A proxy that finds the same when the client "
                                      "starts it refuses the calls it would have asked about"))
    return lines


def _approver_not_looked_up(program: str) -> str | None:
    """Why the program of an --approve-with command: is not looked for, or None when the proxy's check may run.

    The proxy's check looks at the file. Only a name looked up on PATH, or a
    full path on this machine, gets that far; anything else could make
    Windows open a network path (see _never_opened).
    """
    refused = _never_opened(program)
    if refused:
        return f"{refused}, so it cannot tell whether the proxy will start"
    if os.path.dirname(program) and not home.is_absolute(program):
        return (f"names {printable(program, limit=120)!r}, which is a relative path (a full path on Windows starts "
                "with a drive); doctor does not look for it. Write the program's full path")
    return None


def _sandbox_name(value: str) -> str:
    if value not in containment.SANDBOXES:
        raise argparse.ArgumentTypeError(f"choose from {', '.join(containment.SANDBOXES)}")
    return value


def _tool_names(value: str) -> str:
    if value not in mcp_proxy.TOOL_NAME_MODES:
        raise argparse.ArgumentTypeError(f"choose from {', '.join(mcp_proxy.TOOL_NAME_MODES)}")
    return value


def _new_entries(value: str) -> str:
    if value not in mcp_proxy.NEW_ENTRIES_MODES:
        raise argparse.ArgumentTypeError(f"choose from {', '.join(mcp_proxy.NEW_ENTRIES_MODES)}")
    return value


def _old_pin(value: str) -> str:
    if value not in mcp_proxy.OLD_PIN_MODES:
        raise argparse.ArgumentTypeError(f"choose from {', '.join(mcp_proxy.OLD_PIN_MODES)}")
    return value


def _server_change(value: str) -> str:
    if value not in mcp_proxy.SERVER_CHANGE_MODES:
        raise argparse.ArgumentTypeError(f"choose from {', '.join(mcp_proxy.SERVER_CHANGE_MODES)}")
    return value


# The proxy's own check of an option's value: the types and choices of its argument parser. A value for which
# one raises ArgumentTypeError is one the proxy refuses to start with.
_VALUE_CHECKS: dict[str, Callable[[str], Any]] = {
    "--max-message-bytes": mcp_proxy._message_bytes,
    "--approval-timeout": mcp_proxy._approval_timeout,
    "--approve-with": mcp_proxy._approver,
    "--pass-env": mcp_proxy._pass_env_name,
    "--tool-names": _tool_names,
    "--server-memory-mb": mcp_proxy._server_memory_mb,
    "--server-processes": mcp_proxy._server_processes,
    "--server-cpu-seconds": mcp_proxy._server_cpu_seconds,
    "--sandbox": _sandbox_name,
    "--audit-max-bytes": mcp_proxy._audit_max_bytes,
    "--session-group": mcp_proxy._session_group,
    "--on-server-change": _server_change,
    "--new-entries": _new_entries,
    "--pin-max-age": mcp_proxy._pin_max_age,
    "--on-old-pin": _old_pin,
    "--allow-method": mcp_proxy._extra_method,
    "--allow-extension": mcp_proxy._extra_extension,
}
# The options the proxy refuses to start with unless --audit is given too (mcp_proxy.main).
_NEED_AUDIT = ("--audit-key-file", "--audit-required", "--audit-max-bytes")


def _check_server_command(lines: list[Line], server: list[str]) -> None:
    if not server:
        lines.append(Line("fail", "no server command after '--', so the proxy will not start"))
        return
    executable = mcp_proxy._resolve_executable(server[0])
    if executable is None:
        lines.append(Line("fail", f"the server command {printable(server[0], limit=120)!r} is not on this terminal's "
                                  "PATH (the proxy never looks in the current folder); write its full path"))
        return
    unsafe = mcp_proxy._unsafe_for_batch_file(executable, server[1:])
    if unsafe:
        lines.append(Line("fail", f"the proxy will refuse to pass {printable(unsafe[0], limit=60)!r} to the batch file "
                                  f"{printable(executable, limit=120)} (cmd.exe would change it); start the program "
                                  "behind it directly"))


def _check_containment(lines: list[Line], proxy: ProxyCommand) -> str | None:
    """Whether the proxy contains the server (--contain, a limit, --sandbox), and whether it can here.

    Returns "contained", "sandboxed (NAME)" or None. What the options ask for
    is checked as the proxy checks it before it starts (containment.check):
    a sandbox this machine does not have, a folder a sandbox may not show.
    Their values were checked by _check_values.
    """
    if not any(option in CONTAIN_OPTIONS for option, _ in proxy.options):
        return None
    try:
        settings = containment.Settings(
            contain=proxy.has("--contain"),
            memory_mb=_number(proxy.value("--server-memory-mb"), containment.memory_mb),
            processes=_number(proxy.value("--server-processes"), containment.processes),
            cpu_seconds=_number(proxy.value("--server-cpu-seconds"), containment.cpu_seconds),
            sandbox=proxy.value("--sandbox"),
            allow=tuple(_option_path(path) for path in proxy.values("--sandbox-allow")),
            read=tuple(_option_path(path) for path in proxy.values("--sandbox-read")),
            network=proxy.has("--sandbox-network"),
        )
    except ValueError:
        return None  # a value the proxy refuses: already a [fail] line
    control_files = [_option_path(path) for path in (proxy.value("--policy"), proxy.value("--pins"),
                                                     proxy.value("--audit"), proxy.value("--pins-seed")) if path]
    # The audit key file: a bwrap sandbox that would show it to the server is refused (never read here).
    key = proxy.value("--audit-key-file")
    problem = containment.check(settings, mcp_proxy._resolve_executable, control_files=control_files,
                                secret_files=[_option_path(key)] if key else [])
    if problem:
        lines.append(Line("fail", f"the proxy will not start: it cannot contain the server as asked: "
                                  f"{printable(problem, limit=300)}"))
    found = f"sandboxed ({printable(settings.sandbox, limit=20)})" if settings.sandbox else "contained"
    lines.append(Line("info", f"{found}: {printable(containment.describe(settings), limit=300)}"))
    return found


def _number(value: str | None, read: Callable[[str], int]) -> int | None:
    return None if value is None else read(value)


def _check_passed_env(lines: list[Line], proxy: ProxyCommand, entry: dict[str, Any]) -> None:
    """With --clean-env, a variable of the entry's env that is not passed on never reaches the server."""
    env = entry.get("env")
    if not proxy.has("--clean-env") or not isinstance(env, dict):
        return
    passed = set(proxy.values("--pass-env"))
    missing = [name for name in env if name not in passed]
    if missing:
        lines.append(Line("warn", "--clean-env without --pass-env for "
                                  + ", ".join(printable(name, limit=60) for name in missing[:10])
                                  + ": the server will not get those variables"))


def _check_env_redirects(lines: list[Line], proxy: ProxyCommand, entry: dict[str, Any]) -> None:
    """Variables of the entry's env that can make something else start as the proxy (wrapping.env_redirects)."""
    named: dict[str, list[str]] = {}
    for name, changes in env_redirects(entry, proxy):
        named.setdefault(changes, []).append(name)
    for changes, names in named.items():
        shown = ", ".join(printable(name, limit=60) for name in names[:10]) + (" ..." if len(names) > 10 else "")
        lines.append(Line("fail", f"the entry's \"env\" sets {shown}; with that, {changes}, so what starts may not be "
                                  "the proxy this entry describes. Take it out of \"env\" (an --env-file gives a "
                                  "variable to the server alone)"))


# ---- how a server is launched, and secrets ---------------------------------------------------------------

# The rule id of each launch check (launch_lines), and what it means. inspect reports the same checks.
LAUNCH_RULES = {
    "launch.malware": "A server is started from a package that the built-in advisory list names as malware",
    "launch.vulnerable-package": "A server is started from a package version with a published vulnerability",
    "launch.typosquat": "A server's package is named one letter away from a popular MCP package, or as a reference "
                        "server without its scope",
    "launch.unpinned-package": "A package runner fetches a server's package without an exact version",
    "launch.risky-command": "A server's launch command does something risky (inline code, a shell operator, sudo, "
                            "a download piped to a runner, a privileged container, a writable or agent-folder "
                            "mount, a credential file, listening on every address)",
    "launch.sandbox-off": "A server's launch command switches a browser's or a runtime's own protection off "
                          "(--no-sandbox, --disable-web-security, --unsafe-perm)",
}

def launch_lines(words: list[str]) -> list[Line]:
    """doctor's launch checks of a server command (launch.py; wrap, clients and inspect say the same).

    A package of advisories.py: malware fails, a known vulnerability warns;
    a name a letter away from a popular MCP package warns; a package without
    an exact version warns; and so does a risky command, with the full
    command printed (secrets redacted, never cut short).
    """
    if not words:
        return []
    lines = []
    # Each package a runner fetches, behind wrappers too: cmd /c npx ..., env ..., sh -c "npx ...", npm exec.
    for ref in launch.runner_packages(words):
        lines += [Line(level, text, "launch.malware" if level == "fail" else "launch.vulnerable-package")
                  for level, text in launch.advisory_findings(ref)]
        squatted = launch.typosquat_of(ref)
        if squatted:
            subject = (f"the word {_piece(ref.spec, 120)!r}, which may be the package this command runs,"
                       if ref.unsure else f"the package {_piece(ref.spec, 120)!r}")
            lines.append(Line("warn", f"{subject} is named {launch.squat_phrase(ref.name, squatted)}: a typosquat "
                                      "runs someone else's code under a "
                                      "name you meant to trust. Check that it is the package you mean",
                              "launch.typosquat"))
        found = launch.unpinned_spec(ref)
        if found is not None:
            package, pinned = found
            # After an option this check does not know, the word may be that option's value and not the package.
            what = (f"the word {_piece(package, 80)!r} may be the package this command runs (an option before it "
                    "is not one this check knows, so the package cannot be told from that option's value). If it "
                    "is, it" if ref.unsure else f"the package {_piece(package, 80)!r}")
            lines.append(Line("warn", f"{what} is not pinned to an exact "
                                      "version: a new release would run without review. Pin it, for example "
                                      f"{_piece(pinned, 80)}", "launch.unpinned-package"))
    if launch.runs_docker_mcp_gateway(words):
        lines += [Line("info", f"the launch command runs the Docker MCP Gateway, whose version cannot be read from "
                               f"it. Versions before {control_plane.version_text(item.fixed)} have {item.ids}: "
                               f"{item.summary}. Check that `docker mcp version` prints "
                               f"{control_plane.version_text(item.fixed)} or later")
                  for item in advisories.host_advisories(advisories.DOCKER_MCP_GATEWAY)]
    risks = launch.launch_risks(words)
    if risks:
        lines.append(Line("warn", f"the launch command {'; '.join(risks)}. The full command: {full_command(words)}",
                          "launch.risky-command"))
    hidden = launch.hidden_home_program(words)
    if hidden is not None:
        lines.append(Line("info", f"the launch command starts a program from {hidden}, a hidden folder directly in "
                                  "the home folder that is none of those where tools keep their programs: a listing "
                                  "of the home folder does not show it. Check that you put it there"))
    switched_off = launch.sandbox_off(words)
    if switched_off:
        lines.append(Line("warn", f"the launch command gives {', '.join(switched_off)}, which switches a browser's or "
                                  "a runtime's own protection off: a page or a package the server reaches runs with "
                                  "less in its way. Leave it out unless nothing else works", "launch.sandbox-off"))
    return lines


def setting_lines(entry: Any, proxy: ProxyCommand | None = None) -> list[Line]:
    """What a server entry's own members switch off (launch.skipped_questions, launch.loading_env): the client's
    question before a tool call, and the code the server's program loads. Variables that `env_redirects` already
    reports for a wrapped entry are not said twice."""
    lines = [Line("warn", f"the entry's {text}. Every call it covers reaches the server unasked: the proxy's policy "
                          "still applies, the person's own check does not", "doctor.skips-confirmation")
             for _, text in launch.skipped_questions(entry)]
    said = frozenset(name.upper() for name, _ in env_redirects(entry, proxy)) if proxy is not None else frozenset()
    lines += [Line("warn", f"the entry's \"env\" sets {text}. Check that you mean it: code from that place runs as the "
                           "server (the value is not shown)", "doctor.code-loading-env")
              for _, text in launch.loading_env(entry, said, values=False)]
    lines += [Line("warn", f"the entry {text}", "launch.risky-command") for text in launch.listening_env(entry)]
    plain = launch.plain_http_server(entry)
    if plain is not None:
        lines.append(Line("warn", f"the server is reached at {plain}, without encryption: whoever stands between this "
                                  "machine and that one reads the tools it lists, every call and every result, and "
                                  "the token the entry sends, and can change any of them. Use the server's https "
                                  "address", "doctor.server-remote"))
    # Where the entry has its runner fetch the package from, when that is not the public registry: a warning
    # over plain http, and otherwise only said (a company's mirror is written exactly so).
    words = proxy.server if proxy is not None else command_line(entry)
    for plain, text in launch.other_registries(entry, words, said):
        text = ("" if text.startswith("the ") else "the entry's ") + text
        lines.append(Line("warn", f"{text}, over plain http: whoever stands between this machine and that address "
                                  "can hand over another package under the same name and version. Use an https "
                                  "address", "doctor.other-registry") if plain else
                     Line("info", f"{text}, not the public one: the package that address gives under a name is "
                                  "what runs"))
    return lines


def _piece(text: str, limit: int) -> str:
    """A piece of a command to quote in a line: its secrets masked (launch.masked), printable, at most `limit`."""
    return printable(launch.masked(text[:launch.MAX_QUOTED_CHARS]), limit=limit)


def full_command(words: list[str]) -> str:
    """A command as one line to print in full: quoted, printable, recognisable secrets redacted, never cut short.

    Quick on a hostile, megabytes-long command too: words are quoted, and
    runs of plain ASCII text made printable, a piece at a time instead of
    letter by letter (the result is the same as shell_line and printable give).
    """
    line = " ".join(_windows_word(word) for word in words) if sys.platform == "win32" else shell_line(words)
    text = launch.masked(line)  # the built-in secret formats, and a credential written into an address
    pieces, start = [], 0
    for run in _PLAIN_TEXT.finditer(text):  # printable() leaves plain ASCII as it is
        if run.start() > start:
            pieces.append(printable(text[start:run.start()], limit=run.start() - start))
        pieces.append(run.group())
        start = run.end()
    if start < len(text):
        pieces.append(printable(text[start:], limit=len(text) - start))
    return "".join(pieces)


_PLAIN_TEXT = re.compile(r"[ -~]+")


def _windows_word(word: str) -> str:
    """One word as subprocess.list2cmdline quotes it (shell_line on Windows), a piece at a time.

    Backslashes before a quote are doubled and the quote escaped; a word
    with a space or a tab (or none at all) is quoted, its trailing
    backslashes doubled.
    """
    parts = word.split('"')
    pieces = []
    for part in parts[:-1]:
        kept = part.rstrip("\\")
        pieces.append(kept + "\\" * (2 * (len(part) - len(kept))) + '\\"')
    last = parts[-1]
    if word and " " not in word and "\t" not in word:
        return "".join(pieces) + last
    kept = last.rstrip("\\")
    return '"' + "".join(pieces) + kept + "\\" * (2 * (len(last) - len(kept))) + '"'


def _secret_lines(entry: Any) -> list[Line]:
    """Env (and header) names that look like secrets, and arguments that hold one. Never a value.

    A value that is only a reference the client fills in (`${VAR}`,
    server_env.only_a_reference) is no secret in the file and is not named;
    a reference with any other text beside it is.
    """
    if not isinstance(entry, dict):
        return []
    lines = []
    for key in ("env", "headers"):
        values = entry.get(key)
        if not isinstance(values, dict):
            continue
        named = [name for name in values if not only_a_reference(values[name]) and (
            looks_secret(str(name)) or (isinstance(values[name], str) and find_secrets(values[name])))]
        if named:
            shown = ", ".join(printable(name, limit=60) for name in named[:10])
            lines.append(Line("warn", f"{key} holds {shown} in plain text in this file (values not shown); anything "
                                      "that can read the file can read them", "doctor.secret-in-config"))
    args = entry.get("args")
    if isinstance(args, list):
        kinds = sorted({kind for arg in args if isinstance(arg, str) for kind in find_secrets(arg)})
        if kinds:
            lines.append(Line("warn", f"an argument holds what looks like a {', '.join(kinds)}: it shows in process "
                                      "lists and in this file. Pass it in env instead", "doctor.secret-in-config"))
    return lines


# ---- policies, pins, the whole ---------------------------------------------------------------------------

def check_policies(reports: list[ConfigReport]) -> dict[str, PolicyReport]:
    """Load each policy the wrapped entries name, once."""
    found: dict[str, PolicyReport] = {}
    for report in reports:
        for server in report.servers:
            if server.policy and os.path.normcase(server.policy) not in found:
                found[os.path.normcase(server.policy)] = _load(server.policy)
    return found


def _load(path: str) -> PolicyReport:
    try:
        policy = Policy.from_file(path)
    except (OSError, PolicyError) as exc:
        message = file_error_message(path, exc) if isinstance(exc, OSError) else str(exc)
        return PolicyReport(path, False, printable(message.splitlines()[0] if message else "", limit=300))
    asks = sum(rule.action == "ask" for rule in policy.tools)
    summary = f"loads: default {policy.default}, {len(policy.tools)} tool rule(s)"
    if asks:
        summary += f", {asks} 'ask' rule(s), refused by the proxy unless it has an approver (--approve-with)"
    if policy.default == "allow":
        summary += "; default allow: every tool without a rule can be called"
    return PolicyReport(path, True, summary, [printable(text, limit=300) for text in policy.warnings()], policy)


def _add_policy_result(server: ServerReport, policies: dict[str, PolicyReport]) -> None:
    loaded = policies.get(os.path.normcase(server.policy)) if server.policy else None
    if loaded is not None and not loaded.loads:
        server.lines.append(Line("fail", "the policy does not load, so the proxy will not start (see Policies below)"))
        server.status = "broken"
        server.lines = [line for line in server.lines if line.level != "ok"]
    elif (loaded is not None and loaded.policy is not None and loaded.policy.may_ask()
          and server.status in ("protected", "bridged") and not server.asks_through):
        # Not for an entry in monitor mode (nothing is asked there) or a broken one (it has its own lines).
        server.lines.append(Line("warn", "the policy says \"ask\" for some calls, and the entry has no --approve-with, "
                                         "so the proxy refuses them instead of asking a person. To have it ask: "
                                         "unwrap, then wrap again with --approve-with dialog (or elicitation, or "
                                         "command:PROGRAM)"))


def shared_pins(reports: list[ConfigReport]) -> list[tuple[str, list[str]]]:
    """Pins files that more than one server uses: (path, ["client: server", ...])."""
    users: dict[str, list[str]] = {}
    paths: dict[str, str] = {}
    for report in reports:
        for server in report.servers:
            if server.pins:
                key = os.path.normcase(server.pins)
                paths.setdefault(key, server.pins)
                users.setdefault(key, []).append(f"{report.client or report.path.name}: {server.name}")
    return [(paths[key], names) for key, names in users.items() if len(names) > 1]


# How many tool names that collide across two servers doctor and clients write out for one client.
MAX_COLLISIONS_SHOWN = 20
# How many servers one collision names before it counts the rest.
MAX_COLLIDING_NAMES_SHOWN = 6


def servers_by_client(reports: list[ConfigReport]) -> dict[str, list[tuple[str, str]]]:
    """Each client's wrapped servers that have a pins file: client -> [(server, pins file)], for collision_lines.

    A client that reads several configuration files (a user's and a
    project's) has its servers from all of them; a server is then named
    with its file.
    """
    files: dict[str, set[str]] = {}
    for report in reports:
        files.setdefault(report.client or report.path.name, set()).add(str(report.path))
    groups: dict[str, list[tuple[str, str]]] = {}
    for report in reports:
        client = report.client or report.path.name
        for server in report.servers:
            if server.pins:
                label = server.name if len(files[client]) == 1 else f"{server.name} ({report.path.name})"
                groups.setdefault(client, []).append((label, server.pins))
    return groups


def collision_lines(groups: Mapping[str, Sequence[tuple[str, str]]]) -> list[Line]:
    """Tool names pinned for two servers of one client that are equal or look alike: a warning each (report only).

    groups: client -> [(server, pins file)] (servers_by_client). Two names
    look alike when the proxy would take one for the other within one server
    (mcp_protocol.name_skeleton: "send_emaii" beside "send_email"). Across
    servers the proxy does not compare them: a client that shows the model
    both, without the server's name in front of each, lets the model call
    the one it was not meant to (tool shadowing). A pins file that cannot
    be read, or is not a full local path, is passed over (the server's own
    lines say so), and so is a second server with the same pins file (a
    shared pins file is reported as such). Generic names such as "search"
    collide between honest servers too, which is why this blocks nothing.
    """
    lines: list[Line] = []
    for client, servers in groups.items():
        owners: dict[str, list[tuple[str, str]]] = {}  # skeleton -> [(server, name)]
        read: set[str] = set()
        for server, path in servers:
            if os.path.normcase(path) in read:
                continue
            read.add(os.path.normcase(path))
            for name in _pinned_tool_names(path):
                owners.setdefault(name_skeleton(name), []).append((server, name))
        found = sorted(entries for entries in owners.values() if len({server for server, _ in entries}) > 1)
        for entries in found[:MAX_COLLISIONS_SHOWN]:
            lines.append(Line("warn", _collision_text(printable(client, limit=60), entries), "doctor.tool-collision"))
        if len(found) > MAX_COLLISIONS_SHOWN:
            lines.append(Line("warn", f"{printable(client, limit=60)}: {len(found) - MAX_COLLISIONS_SHOWN} more tool "
                                      "name(s) are pinned for more than one server", "doctor.tool-collision"))
    return lines


def _collision_text(client: str, entries: list[tuple[str, str]]) -> str:
    names = {name for _, name in entries}
    shown = ", ".join(f"'{printable(name, limit=80)}' of {printable(server, limit=80)}"
                      for server, name in entries[:MAX_COLLIDING_NAMES_SHOWN])
    shown += f" and {len(entries) - MAX_COLLIDING_NAMES_SHOWN} more" if len(entries) > MAX_COLLIDING_NAMES_SHOWN else ""
    what = "the same tool name is" if len(names) == 1 else "tool names that look alike are"
    return (f"{client}: {what} pinned for more than one server: {shown}. Unless the client puts the server's name "
            "in front of each tool's, the model may call the one it was not meant to (tool shadowing)")


def _pinned_tool_names(path: str) -> list[str]:
    """The tool names a pins file holds; none when it is not a full local path to an ordinary, readable pins file."""
    if _never_opened(path) or not home.is_absolute(path) or not os.path.isfile(path) \
            or _too_big(path, MAX_CHECKED_PINS_BYTES):
        return []
    try:
        return list(pins_file.read_pins_file(path).lists["tools"])
    except (OSError, ValueError, RecursionError):
        return []


def counts(reports: list[ConfigReport]) -> Counter:
    return Counter(server.status for report in reports for server in report.servers)


# ---- the control plane, and the baseline -----------------------------------------------------------------

def control_files(reports: list[ConfigReport], hooks: list[tuple[str, str]]) -> list[ControlFile]:
    """agent-sentinel's own files: each wrapped server's, the Claude Code hooks', and the home folder's."""
    found: list[ControlFile] = []
    for report in reports:
        for server in report.servers:
            whose = f"{report.client or report.path.name}: {server.name}"
            pins = [("pins file", server.pins), ("changes waiting beside the pins file",
                                                 str(pending_path(server.pins)) if server.pins else None)]
            for what, path in [("policy", server.policy), *pins, ("reviewed lock", server.pins_seed),
                               ("audit log", server.audit),
                               ("audit key file", server.audit_key), ("env file", server.env_file),
                               *(("approver program", program) for program in server.approvers)]:
                if path and not _never_opened(path):
                    found.append(ControlFile(what, path, whose))
    for what, path in hooks:
        if not _never_opened(path):
            found.append(ControlFile(what, path, "the Claude Code hook", folder=what == "hook state folder"))
    try:
        found += control_plane.home_files(home.home_folder())
    except home.HomeError:
        pass
    return found


def check_control_plane(reports: list[ConfigReport], policies: dict[str, PolicyReport],
                        settings: list[control_plane.SettingsFile],
                        managed: Sequence[control_plane.ManagedSource] = ()) -> list[Line]:
    """Whether servers, policies or other users can reach agent-sentinel's own files (control_plane.py).

    Lines about one server go into its report; the rest are returned. `managed`: Claude Code's managed
    sources, whose hooks name a policy, a log and a state folder as those of a settings file do.
    """
    hooks = control_plane.hook_paths([*settings, *managed])
    files, too_many = control_plane.unique(control_files(reports, hooks))
    # The installation this doctor itself runs from: a handful of real folders, kept apart from the files
    # above so that a configuration naming a thousand of those cannot crowd it out.
    installation = control_plane.running_installation()
    code, _ = control_plane.unique(control_plane.installation_files(installation))
    index = control_plane.FolderIndex([*files, *code])
    for report in reports:
        for server in report.servers:
            server.lines += [Line("warn", text, "doctor.control-plane")
                             for text in control_plane.server_reaches(server.command[1:], index)]
    lines: list[Line] = []
    budget = control_plane.Budget()
    loaded = [(policy.path, policy.policy) for policy in policies.values() if policy.policy is not None]
    for what, path in hooks:
        if what == "hook policy" and os.path.normcase(os.path.normpath(path)) not in policies:
            loaded += _hook_policy(path, lines)
    for label, policy in dict(loaded).items():
        lines += [Line("warn", text) for text in control_plane.policy_lines(label, policy, files, budget, code)]
    # The audit log's own permissions are the audit log's business (auditlog/firewall), not reported here.
    lines += [Line("warn", text) for text in control_plane.permission_lines(
        [found for found in files if found.what not in ("audit log", "hook audit log")])]
    lines += [Line("warn", text) for text in control_plane.installation_permission_lines(code)]
    lines += [Line("warn", text) for text in control_plane.development_install_lines(installation)]
    lines += [Line("warn", text) for text in control_plane.windows_home_lines()]
    lines += [Line("warn", text) for text in control_plane.home_name_lines()]
    if too_many or budget.exceeded:
        lines.append(Line("warn", "there are more of agent-sentinel's own files and policies than doctor checks in one "
                                  f"run ({control_plane.MAX_CONTROL_FILES} files, {control_plane.MAX_DRY_RUNS} "
                                  "policy checks): not every one was checked"))
    for settings_file in settings:
        if settings_file.error:
            lines.append(Line("warn", f"Claude Code's settings {shown_path(settings_file.path)} cannot be read, so "
                                      f"its hooks were not checked: {settings_file.error}"))
    return lines


def _hook_policy(path: str, lines: list[Line]) -> list[tuple[str, Policy]]:
    """The policy a Claude Code hook of agent-sentinel names, loaded for the control-plane checks."""
    if _never_opened(path) or not home.is_absolute(path) or not os.path.isfile(path) or _too_big(path):
        lines.append(Line("warn", f"the Claude Code hook's policy {printable(path, limit=300)} is not a policy file "
                                  "on this machine that doctor reads, so the hook blocks every call"))
        return []
    loaded = _load(path)
    if loaded.policy is None:
        lines.append(Line("warn", f"the Claude Code hook's policy does not load, so the hook blocks every call: "
                                  f"{loaded.summary}"))
        return []
    return [(path, loaded.policy)]


def baseline_items(reports: list[ConfigReport], settings: list[control_plane.SettingsFile], key: bytes,
                   state: control_plane.SettingsFile | None = None,
                   installed: plugins.Installed | None = None) -> dict[doctor_baseline.Where, str]:
    """What --save-baseline records and --baseline compares: every configuration's servers, Claude Code's
    settings, the servers and switches of its ~/.claude.json (`state`, control_plane.claude_state), the
    plugins and extensions installed (`installed`, plugins.installed), and the hook files of the other hosts
    (host_hook_files)."""
    items: dict[doctor_baseline.Where, str] = {}
    if installed is not None:
        items.update(doctor_baseline.plugin_items(key, installed))
    for host, path in host_hook_files():
        document, error = _hook_file(path)
        items.update(doctor_baseline.hook_file_items(key, host, str(path), document, error))
    items.update(_codex_switch_items(key))
    if state is not None:
        items.update(doctor_baseline.claude_state_items(key, str(state.path), state.document, state.error))
    for report in reports:
        if report.error and report.entries is None:
            items[("config", str(report.path), "(cannot be read)")] = "0" * 64
            continue
        items.update(doctor_baseline.config_items(key, str(report.path), report.entries))
    for settings_file in settings:
        items.update(doctor_baseline.settings_items(key, str(settings_file.path), settings_file.document,
                                                    settings_file.error))
    return items


# How many files of one Copilot hooks folder --baseline records (Copilot reads every .json file in it).
MAX_HOOK_FOLDER_FILES = 1000


def host_hook_files(cwd: Path | None = None) -> list[tuple[str, Path]]:
    """The hooks and settings files of Codex, GitHub Copilot, Cursor, Gemini CLI and Qwen Code that are there for
    this account and in this folder, for --baseline: each host's own (its hook_files), and every .json file of
    Copilot's two hooks folders. A file whose folder cannot be worked out (no home folder) is left out; so are
    the system's files (an administrator's policy hooks, Cursor's enterprise file)."""
    from . import codex_config, copilot_config, cursor_config, gemini_config, qwen_config  # here: --baseline only

    here = cwd if cwd is not None else Path.cwd()
    found: list[tuple[str, Path]] = []
    for host, module in (("codex", codex_config), ("cursor", cursor_config), ("gemini", gemini_config),
                         ("qwen", qwen_config)):
        for written in module.hook_files():
            if written.startswith("~"):
                continue
            path = Path(written) if Path(written).is_absolute() else here / written
            if os.path.lexists(path):
                found.append((host, path))
    user = copilot_config.copilot_home()
    folders = [user / copilot_config.HOOKS_FOLDER] if user is not None else []
    folders.append(here.joinpath(*copilot_config.PROJECT_HOOKS_FOLDER))
    for folder in folders:
        try:
            names = sorted(name for name in os.listdir(folder) if name.lower().endswith(".json"))
        except OSError:
            continue
        found += [("copilot", folder / name) for name in names[:MAX_HOOK_FOLDER_FILES]]
    return found


def _codex_switch_items(key: bytes) -> dict[doctor_baseline.Where, str]:
    """The items of the user's Codex config.toml that decide which hooks run: its [hooks] tables (the hooks the
    user approved) and [features] hooks (the switch). Nothing else of that file: it changes for other reasons."""
    from . import codex_config  # here: --baseline only

    folder = codex_config.codex_home()
    path = folder / codex_config.CONFIG_FILE if folder is not None else None
    if path is None or not os.path.lexists(path):
        return {}
    tables, error = codex_config.read_toml_file(path)
    if tables is None:
        return doctor_baseline.hook_file_items(key, "codex", str(path), None, error)
    features = tables.get("features")
    chosen: dict[str, Any] = {"hooks": tables["hooks"]} if "hooks" in tables else {}
    if isinstance(features, dict) and "hooks" in features:
        chosen["features.hooks"] = features["hooks"]
    return doctor_baseline.hook_file_items(key, "codex", str(path), chosen, None)


def _hook_file(path: Path) -> tuple[Any, str | None]:
    """A hook file's JSON document, or (None, why) when it cannot be read with certainty."""
    try:
        return read_config(path).document, None
    except ConfigError as exc:
        return None, printable(str(exc).splitlines()[0] if str(exc) else "", limit=200)


def exit_code(reports: list[ConfigReport], policies: dict[str, PolicyReport]) -> int:
    found = counts(reports)
    failed = (found["unprotected"] or found["broken"] or any(report.error for report in reports)
              or any(not policy.loads for policy in policies.values()))
    return EXIT_FAIL if failed else EXIT_OK


# ---- output ------------------------------------------------------------------------------------------------

def _mark(level: str) -> str:
    return f"[{level}]".ljust(7)


def print_report(reports: list[ConfigReport], policies: dict[str, PolicyReport],
                 shared: list[tuple[str, list[str]]], code: int, extras: Extras | None = None) -> None:
    print("agent-sentinel doctor: a read-only check; nothing is changed and no server is started.")
    print(f"{_mark('info')}agent-sentinel {__version__}, Python {sys.version.split()[0]}: {shown_path(sys.executable)}")
    try:
        folder = home.home_folder()
        print(f"{_mark('info')}home folder: {shown_path(folder)}" + ("" if folder.is_dir() else " (not created yet)"))
    except home.HomeError as exc:
        print(f"{_mark('warn')}{printable(exc, limit=300)}")
    if extras is not None and extras.stopped is not None:
        print(f"{_mark(extras.stopped.level)}{extras.stopped.text}")
    if extras is not None and extras.advisory_list is not None:
        print(f"{_mark(extras.advisory_list.level)}{extras.advisory_list.text}")
    if extras is not None and extras.bytecode is not None:
        print(f"{_mark(extras.bytecode.level)}{extras.bytecode.text}")
    if not reports:
        print("\nNo MCP client configuration was found. Check a file with: agent-sentinel doctor --config FILE")
    for report in reports:
        _print_config(report)
    if extras is not None and extras.copilot_file is not None:
        print(f"\n{_mark(extras.copilot_file.level)}{extras.copilot_file.text}")
    if policies:
        print("\nPolicies:")
        for policy in policies.values():
            print(f"  {_mark('ok' if policy.loads else 'fail')}{shown_path(policy.path)} {policy.summary}")
            for warning in policy.warnings[:MAX_POLICY_WARNINGS_SHOWN]:
                print(f"  {_mark('warn')}  {warning}")
            if len(policy.warnings) > MAX_POLICY_WARNINGS_SHOWN:
                more = len(policy.warnings) - MAX_POLICY_WARNINGS_SHOWN
                print(f"  {'':7}  ... and {more} more: agent-sentinel validate")
    for path, names in shared:
        print(f"\n{_mark('warn')}{len(names)} servers share the pins file {shown_path(path)}: "
              f"{', '.join(names)}. Give each server its own (wrap does)")
    if extras is not None:
        _print_extras(extras)
    found = counts(reports)
    extensions = sum(len(report.extensions) for report in reports)
    # The servers of plugins that are not known to be behind the proxy: those whose first line is a warning.
    started = sum(1 for server in (extras.plugin_servers if extras is not None else [])
                  if server["findings"] and server["findings"][0]["level"] == "warn")
    print(f"\nSummary: {found['protected']} protected"
          + (f", {found['bridged']} protected through the bridge" if found["bridged"] else "")
          + f", {found['unprotected']} NOT protected, {found['remote']} remote (not protected), "
            f"{found['broken']} broken"
          + (f"; {extensions} Desktop Extension(s), which cannot be wrapped" if extensions else "")
          + (f"; {started} server(s) started by plugins or extensions, NOT behind the proxy" if started else "")
          + ".")
    if code:
        print("Exit code 1: see the [fail] lines.")
    step = _next_step(found, sum(len(report.servers) for report in reports), failed=bool(code), started=started)
    if step:
        print(step)


def _next_step(found: dict[str, int], servers: int, failed: bool = False, started: int = 0) -> str:
    """What to do next, in one line, when there is something to do (since 0.64); "" when there is not.

    Since 0.67 "no MCP server is configured" is said only when that is known: not after a [fail] line (a
    configuration that could not be read may hold servers), nor when plugins or extensions start servers."""
    if found["unprotected"]:
        return ("Next: run the \"To fix:\" command of each server that is NOT protected, restart its client, and run "
                "agent-sentinel doctor again")
    if not servers and not failed and not started:
        return ("Next: no MCP server is configured here. To guard an agent's own tools, install its hooks: "
                "agent-sentinel hook install claude-code (or codex, copilot, cursor, gemini, qwen)")
    return ""


def _print_extras(extras: Extras) -> None:
    """The control plane, and what differs from the --baseline (or where --save-baseline wrote it)."""
    if extras.control_plane:
        print("\nControl plane (agent-sentinel's own files: policies, pins, audit logs, hook state, approvers; and "
              "the installation it runs from):")
        for line in extras.control_plane:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.claude_code:
        print("\nClaude Code hooks (what can switch them off, or decide a call before them):")
        for line in extras.claude_code:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.claude_locks:
        print("\nClaude Code's own locks (its sandbox and the settings only managed settings may set; reported only, "
              "never a failure):")
        for line in extras.claude_locks:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.codex:
        print("\nCodex CLI hooks (installed, approved, and what can switch them off):")
        for line in extras.codex:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.copilot:
        print("\nGitHub Copilot hooks (installed, and what can switch them off or let a call run unchecked):")
        for line in extras.copilot:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.cursor:
        print("\nCursor hooks, experimental (installed, failing closed, and what can let a call run unchecked):")
        for line in extras.cursor:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.gemini:
        print("\nGemini CLI hooks, experimental (installed, switched off, and what lets a call run unchecked):")
        for line in extras.gemini:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.qwen:
        print("\nQwen Code hooks, experimental (installed, switched off, and what lets a call run unchecked):")
        for line in extras.qwen:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.tool_collisions:
        print("\nTool names across the servers of one client (from their pins files; a report, nothing is changed):")
        for line in extras.tool_collisions:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.plugins:
        print("\nPlugins and extensions (the MCP servers and hooks they start, which are not in a client "
              "configuration):")
        for line in extras.plugins:
            print(f"  {_mark(line.level)}{line.text}")
    if extras.baseline_file is not None:
        print(f"\nBaseline {shown_path(extras.baseline_file)}:")
        if not extras.drift:
            print(f"  {_mark('ok')}nothing was added, changed or removed since it was saved")
        for text in extras.drift:
            print(f"  {_mark('fail')}{text}")
        if extras.drift:
            print(f"  {'':7}If you made these changes, save a new baseline: agent-sentinel doctor --save-baseline FILE")
    if extras.saved_baseline is not None:
        print(f"\n{_mark('info')}Saved the baseline to {shown_path(extras.saved_baseline)}; compare with it later: "
              f"agent-sentinel doctor --baseline {shown_path(extras.saved_baseline)}")
    for text in extras.baseline_warnings:
        print(f"  {_mark('warn')}{text}")


def _print_config(report: ConfigReport) -> None:
    label = CLIENTS[report.client].label if report.client in CLIENTS else "Configuration"
    scope = " (project)" if report.scope == "project" else ""
    print(f"\n{label}{scope}: {shown_path(report.path)}" + (f"  ({report.note})" if report.note else ""))
    if report.error:
        print(f"  {_mark('fail')}cannot be read: {report.error}")
        return
    if not report.servers:
        print(f"  {_mark('info')}no servers")
    width = min(24, max([len(server.name) for server in report.servers] or [4]))
    for server in report.servers:
        for line in server.lines:
            print(f"  {_mark(line.level)}{server.name:{width}}  {line.text}")
    for line in report.lines:
        print(f"  {_mark(line.level)}{line.text}")
    if report.extensions:
        print(f"  {_mark('warn')}{len(report.extensions)} Desktop Extension(s), which cannot be wrapped, so NOT "
              f"protected: {', '.join(printable(name, limit=40) for name in report.extensions[:10])}"
              + (" ..." if len(report.extensions) > 10 else ""))


def as_json(reports: list[ConfigReport], policies: dict[str, PolicyReport],
            shared: list[tuple[str, list[str]]], code: int, extras: Extras | None = None) -> dict[str, Any]:
    """The report as plain data; every text from a file is already printable."""
    extras = extras or Extras()
    return {
        "version": __version__,
        "python": printable(sys.executable, limit=500),
        "configs": [{
            "client": report.client,
            "path": printable(report.path, limit=500),
            "scope": report.scope,
            "error": report.error,
            "servers": [{
                "name": server.name,
                "status": server.status,
                "policy": printable(server.policy, limit=500) if server.policy else None,
                "pins": printable(server.pins, limit=500) if server.pins else None,
                "audit": printable(server.audit, limit=500) if server.audit else None,
                "containment": server.containment,
                "bridge": None if server.bridge is None else {
                    "package": bridge.PACKAGE, "spec": server.bridge.spec, "version": server.bridge.version,
                    "address": server.bridge.address, "protected": server.bridge.problem is None},
                "findings": [{"level": line.level, "text": line.text} for line in server.lines],
            } for server in report.servers],
            "findings": [{"level": line.level, "text": line.text} for line in report.lines],
            "desktop_extensions": [printable(name, limit=100) for name in report.extensions],
        } for report in reports],
        "policies": [{"path": printable(policy.path, limit=500), "loads": policy.loads, "summary": policy.summary,
                      "warnings": policy.warnings} for policy in policies.values()],
        "shared_pins": [{"path": printable(path, limit=500), "servers": names} for path, names in shared],
        "advisories": {"last_updated": advisories.LAST_UPDATED,
                       "entries": len(advisories.MALICIOUS) + len(advisories.VULNERABLE), **_own_advisories()},
        "stopped": None if extras.stopped is None else {"level": extras.stopped.level, "text": extras.stopped.text},
        "bytecode": None if extras.bytecode is None else {"level": extras.bytecode.level, "text": extras.bytecode.text},
        "copilot_file": None if extras.copilot_file is None else {"level": extras.copilot_file.level,
                                                                   "text": extras.copilot_file.text},
        "control_plane": [{"level": line.level, "text": line.text} for line in extras.control_plane],
        "claude_code": [{"level": line.level, "text": line.text} for line in extras.claude_code],
        "claude_code_locks": [{"level": line.level, "text": line.text} for line in extras.claude_locks],
        "codex": [{"level": line.level, "text": line.text} for line in extras.codex],
        "copilot": [{"level": line.level, "text": line.text} for line in extras.copilot],
        "cursor": [{"level": line.level, "text": line.text} for line in extras.cursor],
        "gemini": [{"level": line.level, "text": line.text} for line in extras.gemini],
        "qwen": [{"level": line.level, "text": line.text} for line in extras.qwen],
        "plugins": [{"level": line.level, "text": line.text} for line in extras.plugins],
        "plugin_servers": extras.plugin_servers,
        "plugin_hooks": extras.plugin_hooks,
        "tool_collisions": [{"level": line.level, "text": line.text} for line in extras.tool_collisions],
        "baseline": None if extras.baseline_file is None else {
            "file": printable(extras.baseline_file, limit=500), "changes": extras.drift},
        "saved_baseline": printable(extras.saved_baseline, limit=500) if extras.saved_baseline else None,
        "baseline_warnings": extras.baseline_warnings,
        "summary": {status: counts(reports)[status] for status in STATUSES},
        "exit_code": code,
    }


# ---- SARIF output ------------------------------------------------------------------------------------------

# The rule id of everything doctor reports as a finding (a [fail] or a [warn] line), and what it means.
# With LAUNCH_RULES these are all the ids a result of doctor can name: sarif_findings chooses among them,
# and a test holds every line doctor can write to one of them.
SARIF_RULES = {
    "doctor.config-unreadable": "A client configuration cannot be read, so its servers were not checked",
    "doctor.server-unprotected": "A server is started without the proxy, or behind a proxy in monitor mode",
    "doctor.server-broken": "A wrapped server's proxy would not start, or something else may start in its place",
    "doctor.server-remote": "A remote server (a URL) that is not behind the proxy (wrap --bridge can put it there)",
    "doctor.server-bridge": "A remote server's stdio bridge is not pinned, has a known advisory, or is not as wrap "
                            "--bridge wrote it",
    "doctor.server-warning": "A wrapped server's entry leaves a protection out (pins, audit log, a name, an approver)",
    "doctor.secret-in-config": "A configuration holds a secret in plain text (names are shown, never values)",
    "doctor.skips-confirmation": "A server entry lets its tool calls run without the client's question (trust, "
                                 "autoApprove, alwaysAllow)",
    "doctor.code-loading-env": "A server entry's env makes its program load other code (NODE_OPTIONS, LD_PRELOAD, "
                               "PYTHONPATH ...)",
    "doctor.other-registry": "A server entry has its package fetched from another place than the public registry, "
                             "over plain http",
    "doctor.session-group": "The wrapped servers of one client do not share one session group",
    "doctor.desktop-extension": "Desktop Extensions cannot be wrapped, so they are not protected",
    "doctor.policy-does-not-load": "A policy does not load, so the proxy that names it will not start",
    "doctor.policy-warning": "A policy loads, with a setting that is probably a mistake",
    "doctor.shared-pins": "Several servers share one pins file",
    "doctor.tool-collision": "Two servers of one client have pinned tools whose names are equal or look alike",
    "doctor.host-advisory": "The agent host's version is older than the fix of a published advisory",
    "doctor.stopped": "agent-sentinel stop is in force: every hook and proxy refuses every tool call until resume",
    "doctor.control-plane": "The agent, a server or another user can reach agent-sentinel's own files or installation",
    "doctor.claude-code-hooks-off": "A setting switches agent-sentinel's Claude Code hooks off",
    "doctor.claude-code-hooks": "Something can switch agent-sentinel's Claude Code hooks off, or decide a call first",
    "doctor.claude-code-locks": "Claude Code's own sandbox, or a setting only managed settings may set, is not "
                                "locked",
    "doctor.repository-programs": "A Claude Code settings file lets the agent run, without asking, programs the "
                                  "repository's configuration names (git, make, npm run, npx)",
    "doctor.codex-hooks-off": "Codex CLI does not run agent-sentinel's hooks, or a setting switches them off",
    "doctor.codex-hooks": "An entry of agent-sentinel's Codex CLI hooks leaves a call unchecked, or cannot be read",
    "doctor.copilot-hooks-off": "GitHub Copilot does not run agent-sentinel's hooks, or a setting switches them off",
    "doctor.copilot-hooks": "An entry of agent-sentinel's Copilot hooks leaves a call unchecked, or cannot be read",
    "doctor.cursor-hooks-off": "Cursor does not run agent-sentinel's hooks on every call, or an entry fails open",
    "doctor.cursor-hooks": "agent-sentinel's Cursor hooks leave something unchecked, or a file cannot be read",
    "doctor.gemini-hooks-off": "Gemini CLI does not run agent-sentinel's hooks on every call, or a setting switches "
                               "them off",
    "doctor.gemini-hooks": "agent-sentinel's Gemini CLI hooks leave something unchecked, fail open, or a file "
                           "cannot be read",
    "doctor.qwen-hooks-off": "Qwen Code does not run agent-sentinel's hooks on every call, a setting switches them "
                             "off, or an entry fails open",
    "doctor.qwen-hooks": "agent-sentinel's Qwen Code hooks leave something unchecked, need a newer Qwen Code, or a "
                         "file cannot be read",
    "doctor.plugin-server": "An installed plugin or extension starts an MCP server that is not behind the proxy",
    "doctor.plugin-hook": "An installed plugin's hook, monitor or language server runs a command the command reader "
                          "classes (network, install ...) or cannot read",
    "doctor.plugin-not-checked": "An installed plugin or extension, or the record of them, cannot be read with "
                                 "certainty, so what it starts was not checked",
    "doctor.codex-setting": "Codex CLI's config.toml runs commands without its sandbox or its question, or lets "
                            "sandboxed commands reach the network",
    "doctor.baseline-drift": "A server, hook or setting was added, changed or removed since the baseline",
    "doctor.baseline-warning": "Something the baseline covers could not be read, so it was not compared",
}
_SARIF_HELP = (
    "agent-sentinel doctor checks, without changing anything, that every MCP server in the client configurations "
    "is protected by the proxy and that the proxy would start. Run `agent-sentinel doctor` (with --config FILE "
    "for one file) to see the whole checklist; each [fail] line says how to fix what it names."
)
# The levels of a line that are findings: an [ok] or [info] line says nothing is wrong.
_FINDING_LEVELS = ("fail", "warn")


def sarif_rules() -> list[tuple[str, str, str]]:
    """Every rule a result of doctor can name: (id, one line, help)."""
    return [(rule, summary, _SARIF_HELP) for rule, summary in {**SARIF_RULES, **LAUNCH_RULES}.items()]


def server_rule(status: str, line: Line) -> str:
    """The rule id of one [fail] or [warn] line of a server: the line's own, or one from where it stands."""
    if line.rule:
        return line.rule
    if status == "remote":
        return "doctor.server-remote"
    if line.level != "fail":
        return "doctor.server-warning"
    return "doctor.server-unprotected" if status == "unprotected" else "doctor.server-broken"


def sarif_findings(reports: list[ConfigReport], policies: dict[str, PolicyReport],
                   shared: list[tuple[str, list[str]]],
                   extras: Extras | None = None) -> list[tuple[str, str, str, str | None, int | None]]:
    """What doctor found, as plain data for sarif.log: (rule, level, message, file, line).

    One finding for each [fail] and [warn] line of the text output, in its
    order. The file is the configuration a line is about, the policy, or the
    baseline; lines about the machine as a whole (the control plane, Claude
    Code's settings) have none. Every text is already printable.
    """
    extras = extras or Extras()
    found: list[tuple[str, str, str, str | None, int | None]] = []
    for report in reports:
        path = str(report.path)
        if report.error:
            found.append(("doctor.config-unreadable", "fail", f"cannot be read: {report.error}", path, None))
        for server in report.servers:
            found += [(server_rule(server.status, line), line.level, f"{server.name}: {line.text}", path, server.line)
                      for line in server.lines if line.level in _FINDING_LEVELS]
        found += [(line.rule or "doctor.session-group", line.level, line.text, path, None)
                  for line in report.lines if line.level in _FINDING_LEVELS]
        if report.extensions:
            names = ", ".join(printable(name, limit=40) for name in report.extensions[:10])
            found.append(("doctor.desktop-extension", "warn", f"{len(report.extensions)} Desktop Extension(s), which "
                          f"cannot be wrapped, so NOT protected: {names}", path, None))
    if extras.stopped is not None:
        found.append((extras.stopped.rule, extras.stopped.level, extras.stopped.text, None, None))
    if extras.copilot_file is not None and extras.copilot_file.level in _FINDING_LEVELS:
        found.append((extras.copilot_file.rule, extras.copilot_file.level, extras.copilot_file.text, None, None))
    for policy in policies.values():
        if not policy.loads:
            found.append(("doctor.policy-does-not-load", "fail", f"the policy does not load: {policy.summary}",
                          policy.path, None))
        found += [("doctor.policy-warning", "warn", warning, policy.path, None) for warning in policy.warnings]
    for path, names in shared:
        found.append(("doctor.shared-pins", "warn", f"{len(names)} servers share the pins file {shown_path(path)}: "
                      f"{', '.join(names)}. Give each server its own (wrap does)", None, None))
    found += [(line.rule or "doctor.tool-collision", line.level, line.text, None, None)
              for line in extras.tool_collisions if line.level in _FINDING_LEVELS]
    found += [(line.rule or "doctor.control-plane", line.level, line.text, None, None)
              for line in extras.control_plane if line.level in _FINDING_LEVELS]
    found += [(line.rule or ("doctor.claude-code-hooks-off" if line.level == "fail" else "doctor.claude-code-hooks"),
               line.level, line.text, None, None) for line in extras.claude_code if line.level in _FINDING_LEVELS]
    found += [(line.rule or "doctor.claude-code-locks", line.level, line.text, None, None)
              for line in extras.claude_locks if line.level in _FINDING_LEVELS]
    found += [(line.rule or ("doctor.codex-hooks-off" if line.level == "fail" else "doctor.codex-hooks"),
               line.level, line.text, None, None) for line in extras.codex if line.level in _FINDING_LEVELS]
    found += [(line.rule or ("doctor.copilot-hooks-off" if line.level == "fail" else "doctor.copilot-hooks"),
               line.level, line.text, None, None) for line in extras.copilot if line.level in _FINDING_LEVELS]
    found += [(line.rule or ("doctor.cursor-hooks-off" if line.level == "fail" else "doctor.cursor-hooks"),
               line.level, line.text, None, None) for line in extras.cursor if line.level in _FINDING_LEVELS]
    found += [(line.rule or ("doctor.gemini-hooks-off" if line.level == "fail" else "doctor.gemini-hooks"),
               line.level, line.text, None, None) for line in extras.gemini if line.level in _FINDING_LEVELS]
    found += [(line.rule or ("doctor.qwen-hooks-off" if line.level == "fail" else "doctor.qwen-hooks"),
               line.level, line.text, None, None) for line in extras.qwen if line.level in _FINDING_LEVELS]
    found += [(line.rule or "doctor.plugin-not-checked", line.level, line.text, None, None)
              for line in extras.plugins if line.level in _FINDING_LEVELS]
    found += [("doctor.baseline-drift", "fail", text, extras.baseline_file, None) for text in extras.drift]
    found += [("doctor.baseline-warning", "warn", text, extras.baseline_file, None)
              for text in extras.baseline_warnings]
    return found
