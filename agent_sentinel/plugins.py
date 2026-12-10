"""The plugins and extensions installed for this account, and the MCP servers and hooks they start (doctor).

A plugin or an extension brings MCP servers and hooks of its own, which its
host starts from the plugin's files and not from a client configuration. So
`doctor` could say "every stdio server is protected" while a plugin's server
starts with no proxy in front of it. This module reads what is installed and
says what each install starts; `cli_doctor.plugin_lines` judges it with the
launch checks and the command reader. It only reads: nothing is started,
nothing is fetched, and no file is changed. Wrapping a plugin's server is not
offered: the server is in the plugin's own files, which the host replaces
when it updates the plugin, so a change there would not last.

What is read, each from its host's documentation (read on 2026-12-10):

    Claude Code      <plugins root>/installed_plugins.json, and each install it records ("installPath"),
                     only those: a folder of the cache that no record names is not loaded and is not read.
                     The plugins root is the plugins folder in Claude Code's own folder
                     (home.claude_config_folder), or CLAUDE_CODE_PLUGIN_CACHE_DIR when that is set
                     (code.claude.com/docs/en/plugins/loading). The record's shape, version 2, a map of
                     plugin id to a list of installs, is from GitHub issues anthropics/claude-code#15754
                     and #45997, which quote it; the documentation names its fields only. In each install:
                     .claude-plugin/plugin.json ("mcpServers", "hooks", "lspServers",
                     "experimental.monitors" and the older top-level "monitors"), .mcp.json,
                     hooks/hooks.json, .lsp.json and monitors/monitors.json (plugins-reference and
                     plugins/components). ${CLAUDE_PLUGIN_ROOT} is the install folder and
                     ${CLAUDE_PLUGIN_DATA} <plugins root>/data/<id>.
    Gemini CLI       ~/.gemini/extensions/<name>/gemini-extension.json: its "mcpServers"
                     (geminicli.com/docs/extensions/reference, last updated 2026-11-25). ${extensionPath}
                     is the extension's folder and ${/} the path separator. Its hooks/hooks.json is named
                     and not read: no page that was read shows that file's shape.
    Qwen Code        ~/.qwen/extensions/<name>/qwen-extension.json: its "mcpServers"
                     (qwen-code-docs, extension introduction, last updated 2026-11-13); ${extensionPath},
                     ${/} and ${pathSeparator}. An Agent Plugin there (a root plugin.json) is read as below.
    GitHub Copilot   <Copilot's folder>/installed-plugins/<marketplace>/<plugin> and .../_direct/<source>
                     (docs.github.com, Copilot CLI plugin reference): the first manifest of
                     .plugin/plugin.json, plugin.json, .github/plugin/plugin.json,
                     .claude-plugin/plugin.json, its "hooks" and "mcpServers" (a path or an object), else
                     hooks.json, hooks/hooks.json, .mcp.json and .github/mcp.json. ${PLUGIN_ROOT} is the
                     plugin's folder. Copilot's folder is COPILOT_HOME, or ~/.copilot.
    Codex CLI        <Codex's folder>/plugins/cache/<marketplace>/<plugin>/<version>
                     (developers.openai.com/codex/plugins/build): plugin.json at the root, or
                     .codex-plugin/plugin.json; mcp.json at the root; the hooks of
                     "extensions" -> "com.openai" -> "hooks" (or a .codex-plugin manifest's "hooks"), else
                     hooks/hooks.json. ${PLUGIN_ROOT} is the plugin's folder. Codex's folder is
                     CODEX_HOME, or ~/.codex.

An Agent Plugin (a root plugin.json whose "$schema" names agent-plugins.org,
the Agent Plugins specification 1.0.0) keeps its servers in a root mcp.json.

A hooks file holds {"hooks": {EVENT: [...]}}; an inline hooks object of a
manifest is the event map itself, or that same {"hooks": ...} (Copilot and
Codex do not say which, and either is read the one way it can be). The
handlers are read by scan-repo's reader (repo_scan._hook_entries), which
fails closed on a shape it does not know. An MCP file holds {"mcpServers":
{...}}; Claude Code also takes the servers at the top of the file.

Fail closed: anything that cannot be read with certainty is named "not
checked", with why: a record or a manifest that is not strict JSON, too
large or nested too deeply, an install folder outside the host's own folder
(a link, or a path the record names) or on another machine, a component path
that is absolute, has "..", or leads out of the plugin's folder, a shape no
page documents. Bounds: MAX_INSTALLS installs of each host, MAX_FOLDER_ENTRIES
entries of a folder looked at, MAX_FILE_BYTES of one file and MAX_TOTAL_BYTES
of all, MAX_COMPONENT_FILES files a manifest names for one component,
MAX_SERVERS and MAX_HOOKS of one plugin, MAX_DEPTH of nesting.

Not read: plugins synced from claude.ai (no install record), --plugin-dir and
skills-folder plugins, a plugin's bin/ folder, skills, agents and commands,
an MCP bundle (.mcpb, .dxt: named, not opened), Codex's "apps" file, and
whether the host has each plugin enabled or its hooks trusted.
"""

from __future__ import annotations

import itertools
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from . import home, jsonutil

CLAUDE_CODE = "Claude Code"
GEMINI = "Gemini CLI"
QWEN = "Qwen Code"
COPILOT = "GitHub Copilot"
CODEX = "Codex CLI"

# Claude Code's plugins root, its record of installs, and the one record format read.
CLAUDE_PLUGINS_FOLDER = "plugins"
CLAUDE_CACHE_VARIABLE = "CLAUDE_CODE_PLUGIN_CACHE_DIR"
CLAUDE_RECORD = "installed_plugins.json"
CLAUDE_RECORD_VERSION = 2
CLAUDE_MANIFEST = (".claude-plugin", "plugin.json")
# A plugin id becomes the name of its data folder with every character but these replaced by "-".
_DATA_NAME = re.compile(r"[^A-Za-z0-9_-]")
# Gemini CLI's and Qwen Code's extensions.
GEMINI_EXTENSIONS = (".gemini", "extensions")
GEMINI_MANIFEST = "gemini-extension.json"
QWEN_EXTENSIONS = (".qwen", "extensions")
QWEN_MANIFEST = "qwen-extension.json"
# GitHub Copilot's installed plugins, and its manifests in the order Copilot checks them.
COPILOT_PLUGINS = "installed-plugins"
COPILOT_MANIFESTS = ((".plugin", "plugin.json"), ("plugin.json",), (".github", "plugin", "plugin.json"),
                     (".claude-plugin", "plugin.json"))
COPILOT_HOOK_FILES = (("hooks.json",), ("hooks", "hooks.json"))
COPILOT_MCP_FILES = ((".mcp.json",), (".github", "mcp.json"))
# Codex CLI's plugin cache (marketplace / plugin / version) and its manifests.
CODEX_CACHE = ("plugins", "cache")
CODEX_MANIFESTS = (("plugin.json",), (".codex-plugin", "plugin.json"))
# An Agent Plugin: a root plugin.json whose $schema names the specification, and its root mcp.json.
AGENT_PLUGIN_SCHEMA = "agent-plugins.org"
AGENT_PLUGIN_MCP = "mcp.json"
# The file names of a plugin's defaults that every host here shares.
HOOKS_FILE = ("hooks", "hooks.json")

MAX_INSTALLS = 200  # installs (or extension folders) of one host that are read
MAX_FOLDER_ENTRIES = 1_000  # entries of one folder that are looked at
MAX_FILE_BYTES = 1024 * 1024  # of one record, manifest, hooks or MCP file
MAX_TOTAL_BYTES = 32 * 1024 * 1024  # of every file read in one run
MAX_COMPONENT_FILES = 32  # files one manifest names for one component
MAX_SERVERS = 100  # servers of one plugin
MAX_HOOKS = 200  # hook, monitor and language-server commands of one plugin
MAX_DEPTH = 64  # nesting of a value the plugin's variables are put into
MAX_PATH_CHARS = 4096  # of a path a record or a manifest names

# What a command a plugin runs is read with in place of the folders its variables name. The install folder is
# inside the host's own folder (~/.claude, ~/.codex ...), which the command reader protects: read with the real
# path, every script a plugin runs from its own folder would count as reading an agent's configuration.
STAND_INS = {"CLAUDE_PLUGIN_ROOT": "/plugin-root", "CLAUDE_PLUGIN_DATA": "/plugin-data",
             "extensionPath": "/plugin-root", "PLUGIN_ROOT": "/plugin-root", "/": "/", "pathSeparator": "/"}


@dataclass
class Server:
    """An MCP server a plugin starts: its entry with the plugin's variables put in, or the bundle it names."""

    host: str
    plugin: str
    name: str
    entry: Any
    source: str  # the file the entry is in
    bundle: str = ""  # an .mcpb or .dxt path or URL, which is not opened


@dataclass
class Hook:
    """A command a plugin has its host run: a hook's, a monitor's or a language server's."""

    host: str
    plugin: str
    kind: str  # "hook", "monitor" or "language server"
    event: str  # the hook's event, the monitor's or the language server's name
    shown: str  # the command as it is shown
    command: str  # the command as the command reader reads it
    shell: str  # "bash" or "powershell"
    source: str
    url: str = ""  # a hook of another type ("http" ...): where it sends; its type is in `command`


@dataclass
class NotChecked:
    host: str
    plugin: str  # "" for the record or the folder of the host as a whole
    path: str
    why: str


@dataclass
class Installed:
    """What doctor found installed: every list in the order it was read."""

    plugins: list[tuple[str, str, str]] = field(default_factory=list)  # (host, plugin, folder)
    servers: list[Server] = field(default_factory=list)
    hooks: list[Hook] = field(default_factory=list)
    not_checked: list[NotChecked] = field(default_factory=list)
    unread_hooks: list[tuple[str, str, str]] = field(default_factory=list)  # (host, plugin, file): not read


class _Unreadable(ValueError):
    """A file or a value that cannot be read with certainty; its text says why."""


class _Budget:
    """What is left to read in one run."""

    def __init__(self) -> None:
        self.bytes = MAX_TOTAL_BYTES


# ---- reading files with care ----------------------------------------------------------------------------------

def _never_opened(path: str) -> str | None:
    """Why `path` must not be touched at all (a path on another machine, a device path), or None."""
    from .cli_doctor import _never_opened as doctor_rule  # here: the one rule doctor keeps for every path

    return doctor_rule(path)


def _real(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def inside(path: str | Path, folder: str | Path) -> bool:
    """Whether `path`, with every link followed, is `folder` or inside it (with its links followed too)."""
    try:
        real, top = _real(str(path)), _real(str(folder))
        return os.path.commonpath([real, top]) == top
    except (OSError, ValueError):  # another drive, a name the system refuses
        return False


def _read(path: Path, folder: Path, budget: _Budget) -> Any:
    """The JSON value of a file inside `folder`; None when there is no such file. _Unreadable otherwise."""
    why = _never_opened(str(path))
    if why:
        raise _Unreadable(f"it {why}")
    try:
        if not os.path.lexists(path):
            return None
        if not inside(path, folder):
            raise _Unreadable("it leads out of the plugin's folder (a link)")
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise _Unreadable("it is not a plain file")
        if info.st_size > MAX_FILE_BYTES:
            raise _Unreadable(f"it is larger than {MAX_FILE_BYTES} bytes")
        if info.st_size > budget.bytes:
            raise _Unreadable(f"doctor reads at most {MAX_TOTAL_BYTES} bytes of plugin files, and this one is past it")
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise _Unreadable(f"it cannot be read ({exc.strerror or type(exc).__name__})") from exc
    budget.bytes -= len(raw)
    if len(raw) > MAX_FILE_BYTES:
        raise _Unreadable(f"it is larger than {MAX_FILE_BYTES} bytes")
    try:
        value = jsonutil.loads(raw.decode("utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise _Unreadable("it is not UTF-8 text") from exc
    except (ValueError, RecursionError) as exc:
        raise _Unreadable(_NOT_STRICT) from exc
    # Whether json gives up on deep nesting depends on the interpreter's stack (Python 3.12 and later on Linux
    # parse what Windows refuses), so the depth is checked here, the same everywhere.
    if _deeper_than(value, MAX_DEPTH):
        raise _Unreadable(_NOT_STRICT)
    return value


_NOT_STRICT = "it is not strict JSON (no comments, no repeated keys, no absurd nesting)"


def _deeper_than(value: Any, limit: int) -> bool:
    """Whether a parsed JSON value nests lists and objects more than `limit` levels deep (read without recursion)."""
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (list, dict)):
            if depth >= limit:
                return True
            stack.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))
    return False


def _folders(parent: Path, found: Installed, host: str) -> list[Path]:
    """The folders in `parent`, by name, at most MAX_FOLDER_ENTRIES looked at; [] when there is none."""
    why = _never_opened(str(parent))
    if why:
        found.not_checked.append(NotChecked(host, "", str(parent), f"it {why}"))
        return []
    try:
        with os.scandir(parent) as entries:
            listed = list(itertools.islice(entries, MAX_FOLDER_ENTRIES + 1))
    except FileNotFoundError:
        return []
    except OSError as exc:
        found.not_checked.append(NotChecked(host, "", str(parent),
                                            f"it cannot be listed ({exc.strerror or type(exc).__name__})"))
        return []
    if len(listed) > MAX_FOLDER_ENTRIES:
        found.not_checked.append(NotChecked(host, "", str(parent), f"it holds more than {MAX_FOLDER_ENTRIES} "
                                                                   "entries; only the first were looked at"))
        listed = listed[:MAX_FOLDER_ENTRIES]
    folders = []
    for entry in sorted(listed, key=lambda item: item.name):
        try:
            if entry.is_dir():  # a link to a folder counts: whether it leads out is told when it is read
                folders.append(Path(entry.path))
        except OSError:
            continue
    return folders


def component_path(folder: Path, written: Any) -> Path:
    """The file a manifest names for a component, inside the plugin's folder. _Unreadable for a path that is not
    text, is absolute, has "..", or names the home folder: every host here refuses or would not stay inside."""
    if not isinstance(written, str) or not written.strip() or len(written) > MAX_PATH_CHARS or "\x00" in written:
        raise _Unreadable("a component path that is not usable text")
    parts = re.split(r"[\\/]", written)
    if written.startswith(("/", "\\", "~")) or re.match(r"[A-Za-z]:", written) or ".." in parts:
        raise _Unreadable(f"the component path {written!r} is absolute or has \"..\": the host refuses a path out of "
                          "the plugin's folder")
    return folder.joinpath(*(part for part in parts if part not in ("", ".")))


# ---- the plugin's variables ---------------------------------------------------------------------------------

def expanded(value: Any, variables: Mapping[str, str], depth: int = 0) -> Any:
    """`value` with each ${NAME} of `variables` put in, in every text it holds. _Unreadable past MAX_DEPTH."""
    if depth > MAX_DEPTH:
        raise _Unreadable(f"it is nested deeper than {MAX_DEPTH} levels")
    if isinstance(value, str):
        for name, text in variables.items():
            value = value.replace("${" + name + "}", text)
        return value
    if isinstance(value, list):
        return [expanded(item, variables, depth + 1) for item in value]
    if isinstance(value, dict):
        return {key: expanded(item, variables, depth + 1) for key, item in value.items()}
    return value


# ---- what a plugin holds -------------------------------------------------------------------------------------

class _Plugin:
    """One install being read: where it is, what its host calls it, and what is found in it."""

    def __init__(self, host: str, name: str, folder: Path, variables: Mapping[str, str], found: Installed,
                 budget: _Budget) -> None:
        self.host, self.name, self.folder, self.variables = host, name, folder, variables
        self.found, self.budget = found, budget
        self.servers: dict[str, Server] = {}  # a name declared later replaces an earlier one
        self.hooks: list[Hook] = []
        self.too_many = False  # more commands than MAX_HOOKS, said once
        found.plugins.append((host, name, str(folder)))

    def not_checked(self, path: Path | str, why: str) -> None:
        self.found.not_checked.append(NotChecked(self.host, self.name, str(path), why))

    def read(self, path: Path) -> Any:
        """A file of the plugin, or None when it is not there; a file that cannot be read is named."""
        try:
            return _read(path, self.folder, self.budget)
        except _Unreadable as exc:
            self.not_checked(path, str(exc))
            return None

    def file(self, written: Any) -> Path | None:
        try:
            return component_path(self.folder, written)
        except _Unreadable as exc:
            self.not_checked(self.folder, str(exc))
            return None

    def each(self, value: Any) -> list[Any]:
        """A component value that may be one item or a list of them, at most MAX_COMPONENT_FILES."""
        items = value if isinstance(value, list) else [value]
        if len(items) > MAX_COMPONENT_FILES:
            self.not_checked(self.folder, f"a component names more than {MAX_COMPONENT_FILES} items; only the first "
                                          "were read")
        return items[:MAX_COMPONENT_FILES]

    # -- servers --

    def server_map(self, servers: Any, source: Path, top_level: bool = False) -> None:
        """The servers of an MCP file or an inline map. `top_level`: the file may hold them without a wrapper."""
        if isinstance(servers, dict) and "mcpServers" in servers:
            servers = servers["mcpServers"]
        elif not top_level:
            if servers is not None:
                self.not_checked(source, "it has no \"mcpServers\" object, the one shape read")
            return
        if not isinstance(servers, dict):
            self.not_checked(source, "its servers are not an object of names")
            return
        for name, entry in servers.items():
            if len(self.servers) >= MAX_SERVERS and name not in self.servers:
                self.not_checked(source, f"the plugin has more than {MAX_SERVERS} servers; only the first were read")
                return
            try:
                entry = expanded(entry, self.variables)
            except _Unreadable as exc:
                self.not_checked(source, str(exc))
                continue
            self.servers[str(name)] = Server(self.host, self.name, str(name), entry, str(source))

    def server_file(self, path: Path, top_level: bool = False) -> None:
        document = self.read(path)
        if document is not None:
            self.server_map(document, path, top_level)

    def declared_servers(self, value: Any, source: Path, top_level: bool, bundles: bool) -> None:
        """A manifest's "mcpServers": a file, an inline map, a bundle (when the host takes one), or a list of them."""
        for item in self.each(value):
            if isinstance(item, dict):
                self.server_map({"mcpServers": item}, source)
            elif isinstance(item, str) and bundles and item.lower().endswith((".mcpb", ".dxt")):
                name = item.rsplit("/", 1)[-1]
                self.servers.setdefault(f"bundle:{name}", Server(self.host, self.name, name, None, str(source),
                                                                 bundle=item))
            elif isinstance(item, str):
                path = self.file(item)
                if path is not None:
                    self.server_file(path, top_level)
            else:
                self.not_checked(source, "its \"mcpServers\" is not a path, an object or a list of them")

    # -- hooks --

    def hook_events(self, events: Any, source: Path) -> None:
        """Every command of an event map, through scan-repo's reader of hook handlers."""
        from .repo_scan import _hook_entries  # here: only doctor's plugin section needs it

        read = _hook_entries(events)
        if read.unknown:
            self.not_checked(source, f"its hooks are in a shape doctor does not read ({read.unknown})")
        if not read.complete:
            self.not_checked(source, "it has more hook entries than doctor reads; only the first were read")
        for event, shown, command, shell, _ in read.commands:
            self.add_hook("hook", event, shown, command, shell, source)
        for event, kind, url in read.others:
            self.add_hook("hook", event, kind, kind, "bash", source, url=url or "-")

    def hook_file(self, path: Path) -> None:
        document = self.read(path)
        if document is None:
            return
        if not isinstance(document, dict) or not isinstance(document.get("hooks"), dict):
            self.not_checked(path, "it has no \"hooks\" object, the one shape read")
            return
        self.hook_events(document["hooks"], path)

    def declared_hooks(self, value: Any, source: Path) -> None:
        """A manifest's "hooks": a file, an inline event map (or {"hooks": map}), or a list of them."""
        for item in self.each(value):
            if isinstance(item, dict):
                inner = item.get("hooks")
                self.hook_events(inner if isinstance(inner, dict) else item, source)
            elif isinstance(item, str):
                path = self.file(item)
                if path is not None:
                    self.hook_file(path)
            else:
                self.not_checked(source, "its \"hooks\" is not a path, an object or a list of them")

    def add_hook(self, kind: str, event: str, shown: str, command: str, shell: str, source: Path,
                 url: str = "") -> None:
        """One command, as written: shown with the plugin's variables put in, and read with STAND_INS for them."""
        if len(self.hooks) >= MAX_HOOKS:
            if not self.too_many:
                self.not_checked(source, f"the plugin runs more than {MAX_HOOKS} commands; only the first were read")
            self.too_many = True
            return
        stand_ins = {name: STAND_INS.get(name, value) for name, value in self.variables.items()}
        self.hooks.append(Hook(self.host, self.name, kind, str(event), expanded(shown, self.variables),
                               expanded(command, stand_ins), shell, str(source), expanded(url, self.variables)))

    def finish(self) -> None:
        self.found.servers += self.servers.values()
        self.found.hooks += self.hooks


def _shell_line(words: list[str]) -> str:
    """Words as one POSIX command line, as scan-repo reads an exec-form hook."""
    from .cli_common import shell_line

    return shell_line(words, "linux")


# ---- Claude Code ---------------------------------------------------------------------------------------------

def claude_plugins_root(environ: Mapping[str, str], platform: str) -> Path | None | str:
    """Claude Code's plugins root; None without a user folder; a text saying why when the variable is unusable."""
    moved = environ.get(CLAUDE_CACHE_VARIABLE, "")
    if moved:
        if len(moved) > MAX_PATH_CHARS or "\x00" in moved or not home.is_absolute(moved, platform):
            return f"{CLAUDE_CACHE_VARIABLE} is set to something that is no full path"
        return Path(moved)
    folder = home.claude_config_folder(environ, platform)
    return None if folder is None else folder / CLAUDE_PLUGINS_FOLDER


def _claude(environ: Mapping[str, str], platform: str, found: Installed, budget: _Budget,
            disabled: frozenset[str]) -> None:
    root = claude_plugins_root(environ, platform)
    if isinstance(root, str):
        found.not_checked.append(NotChecked(CLAUDE_CODE, "", CLAUDE_CACHE_VARIABLE, root))
        return
    if root is None:
        return
    record = root / CLAUDE_RECORD
    try:
        document = _read(record, root, budget)
    except _Unreadable as exc:
        found.not_checked.append(NotChecked(CLAUDE_CODE, "", str(record), str(exc)))
        return
    if document is None:
        return
    plugins = document.get("plugins") if isinstance(document, dict) else None
    version = document.get("version") if isinstance(document, dict) else None
    if version != CLAUDE_RECORD_VERSION or not isinstance(plugins, dict):
        found.not_checked.append(NotChecked(CLAUDE_CODE, "", str(record), "it is in a format doctor does not know "
                                            f"(it reads version {CLAUDE_RECORD_VERSION}, a map of plugins)"))
        return
    seen: set[str] = set()
    count = 0
    for plugin_id, installs in plugins.items():
        plugin_id = str(plugin_id)
        if not isinstance(installs, list):
            found.not_checked.append(NotChecked(CLAUDE_CODE, plugin_id, str(record), "its record is not a list"))
            continue
        for install in installs:
            count += 1
            if count > MAX_INSTALLS:
                found.not_checked.append(NotChecked(CLAUDE_CODE, "", str(record), f"it records more than "
                                                    f"{MAX_INSTALLS} installs; only the first were read"))
                return
            _claude_install(plugin_id, install, root, record, found, budget, seen, disabled, platform)


def _claude_install(plugin_id: str, install: Any, root: Path, record: Path, found: Installed, budget: _Budget,
                    seen: set[str], disabled: frozenset[str], platform: str) -> None:
    path = install.get("installPath") if isinstance(install, dict) else None
    if not isinstance(path, str) or len(path) > MAX_PATH_CHARS or "\x00" in path or not home.is_absolute(path,
                                                                                                         platform):
        found.not_checked.append(NotChecked(CLAUDE_CODE, plugin_id, str(record), "its install has no full path "
                                                                                 "(\"installPath\")"))
        return
    why = _never_opened(path)
    if why:
        found.not_checked.append(NotChecked(CLAUDE_CODE, plugin_id, path, f"it {why}"))
        return
    if not inside(path, root):
        found.not_checked.append(NotChecked(CLAUDE_CODE, plugin_id, path, f"it is not inside {root} (a link, a "
                                            "plugin loaded in place from a local marketplace, or a record someone "
                                            "changed): read it yourself"))
        return
    key = _real(path)
    if key in seen or not os.path.isdir(path):
        return  # one folder recorded twice (two projects), or an install the cache no longer holds
    seen.add(key)
    scope, project = install.get("scope"), install.get("projectPath")
    name = plugin_id
    if scope in ("project", "local") and isinstance(project, str):
        name += f" (installed for the project {project[:300]})"
    if plugin_id in disabled:
        name += " (switched off in your settings, unless a project switches it on)"
    folder = Path(path)
    shown_root = str(folder).replace("\\", "/") if platform == "win32" else str(folder)  # as Claude Code writes it
    data = root / "data" / _DATA_NAME.sub("-", plugin_id)
    variables = {"CLAUDE_PLUGIN_ROOT": shown_root, "CLAUDE_PLUGIN_DATA": str(data)}
    plugin = _Plugin(CLAUDE_CODE, name, folder, variables, found, budget)
    manifest_path = folder.joinpath(*CLAUDE_MANIFEST)
    manifest = plugin.read(manifest_path)
    if manifest is not None and not isinstance(manifest, dict):
        plugin.not_checked(manifest_path, "it is not a JSON object")
        manifest = None
    manifest = manifest or {}
    plugin.server_file(folder / ".mcp.json", top_level=True)
    if "mcpServers" in manifest:
        plugin.declared_servers(manifest["mcpServers"], manifest_path, top_level=True, bundles=True)
    plugin.hook_file(folder.joinpath(*HOOKS_FILE))
    if "hooks" in manifest:
        plugin.declared_hooks(manifest["hooks"], manifest_path)
    _claude_language_servers(plugin, manifest, manifest_path)
    _claude_monitors(plugin, manifest, manifest_path)
    plugin.finish()


def _claude_language_servers(plugin: _Plugin, manifest: dict[str, Any], manifest_path: Path) -> None:
    """.lsp.json (a map of name to server, no wrapper) and the manifest's "lspServers": programs Claude Code starts."""
    def servers(document: Any, source: Path) -> None:
        if not isinstance(document, dict):
            plugin.not_checked(source, "its language servers are not an object of names")
            return
        for name, entry in document.items():
            from .wrapping import command_line  # [command, *args], as a server entry is read

            words = command_line(entry)
            if words is None:
                plugin.not_checked(source, f"the language server {str(name)[:60]!r} has no usable \"command\"")
                continue
            plugin.add_hook("language server", str(name), _shell_line(words), _shell_line(words), "bash", source)

    default = plugin.folder / ".lsp.json"
    document = plugin.read(default)
    if document is not None:
        servers(document, default)
    for item in plugin.each(manifest.get("lspServers")) if "lspServers" in manifest else []:
        if isinstance(item, dict):
            servers(item, manifest_path)
        elif isinstance(item, str):
            path = plugin.file(item)
            document = plugin.read(path) if path is not None else None
            if document is not None and path is not None:
                servers(document, path)
        else:
            plugin.not_checked(manifest_path, "its \"lspServers\" is not a path, an object or a list of them")


def _claude_monitors(plugin: _Plugin, manifest: dict[str, Any], manifest_path: Path) -> None:
    """The monitors: "experimental.monitors" (or the older top-level "monitors"), else monitors/monitors.json. Each
    is a shell command Claude Code keeps running in the background."""
    experimental = manifest.get("experimental")
    declared = experimental.get("monitors") if isinstance(experimental, dict) else None
    declared = manifest.get("monitors") if declared is None else declared
    source = manifest_path
    if declared is None:
        source = plugin.folder / "monitors" / "monitors.json"
        declared = plugin.read(source)
        if declared is None:
            return
    elif isinstance(declared, str):
        path = plugin.file(declared)
        if path is None:
            return
        source, declared = path, plugin.read(path)
        if declared is None:
            return
    if not isinstance(declared, list):
        plugin.not_checked(source, "its monitors are not a list")
        return
    for monitor in declared[:MAX_HOOKS + 1]:  # one past the bound, so add_hook says the rest were not read
        command = monitor.get("command") if isinstance(monitor, dict) else None
        if not isinstance(command, str):
            plugin.not_checked(source, "a monitor has no \"command\"")
            continue
        name = monitor.get("name")
        plugin.add_hook("monitor", name if isinstance(name, str) else "?", command, command, "bash", source)


# ---- Gemini CLI and Qwen Code --------------------------------------------------------------------------------

def _extensions(host: str, folder: Path, manifest_name: str, variables: Mapping[str, str], found: Installed,
                budget: _Budget) -> None:
    for extension in _folders(folder, found, host)[:MAX_INSTALLS]:
        if not inside(extension, folder):
            found.not_checked.append(NotChecked(host, extension.name, str(extension), "it is a link to a folder "
                                                "elsewhere (an extension linked for development?): read it yourself"))
            continue
        values = {name: str(extension) if text == "" else text for name, text in variables.items()}
        plugin = _Plugin(host, extension.name, extension, values, found, budget)
        manifest_path = extension / manifest_name
        manifest = plugin.read(manifest_path)
        if manifest is None:
            if not _agent_plugin(plugin) and not os.path.lexists(manifest_path):
                plugin.not_checked(extension, f"it has no {manifest_name} or Agent Plugin manifest, so what it "
                                              "starts is not known")
            plugin.finish()
            continue
        if not isinstance(manifest, dict):
            plugin.not_checked(manifest_path, "it is not a JSON object")
        elif "mcpServers" in manifest:
            plugin.server_map({"mcpServers": manifest["mcpServers"]}, manifest_path)
        hooks = extension.joinpath(*HOOKS_FILE)
        if host == GEMINI and os.path.lexists(hooks):
            found.unread_hooks.append((host, extension.name, str(hooks)))
        plugin.finish()


def _agent_plugin(plugin: _Plugin) -> bool:
    """An Agent Plugin at the plugin's root: its mcp.json read. False when there is none."""
    manifest = plugin.read(plugin.folder / "plugin.json")
    schema = manifest.get("$schema") if isinstance(manifest, dict) else None
    if not isinstance(schema, str) or AGENT_PLUGIN_SCHEMA not in schema:
        return False
    plugin.server_file(plugin.folder / AGENT_PLUGIN_MCP)
    return True


# ---- GitHub Copilot ------------------------------------------------------------------------------------------

def _copilot(folder: Path, found: Installed, budget: _Budget) -> None:
    root = folder / COPILOT_PLUGINS
    installs = [plugin for group in _folders(root, found, COPILOT) for plugin in _folders(group, found, COPILOT)]
    if len(installs) > MAX_INSTALLS:
        found.not_checked.append(NotChecked(COPILOT, "", str(root), f"it holds more than {MAX_INSTALLS} plugins; "
                                                                    "only the first were read"))
    for install in installs[:MAX_INSTALLS]:
        name = f"{install.parent.name}/{install.name}"
        if not inside(install, root):
            found.not_checked.append(NotChecked(COPILOT, name, str(install), "it is a link to a folder elsewhere: read "
                                                                             "it yourself"))
            continue
        plugin = _Plugin(COPILOT, name, install, {"PLUGIN_ROOT": str(install)}, found, budget)
        if _agent_plugin(plugin):
            plugin.finish()
            continue
        manifest, manifest_path = None, install
        for parts in COPILOT_MANIFESTS:
            candidate = install.joinpath(*parts)
            if os.path.lexists(candidate):
                manifest, manifest_path = plugin.read(candidate), candidate
                break
        manifest = manifest if isinstance(manifest, dict) else {}
        if "mcpServers" in manifest:
            plugin.declared_servers(manifest["mcpServers"], manifest_path, top_level=False, bundles=False)
        else:
            for parts in COPILOT_MCP_FILES:
                plugin.server_file(install.joinpath(*parts))
        if "hooks" in manifest:
            plugin.declared_hooks(manifest["hooks"], manifest_path)
        else:
            for parts in COPILOT_HOOK_FILES:
                plugin.hook_file(install.joinpath(*parts))
        plugin.finish()


# ---- Codex CLI -----------------------------------------------------------------------------------------------

def _codex(folder: Path, found: Installed, budget: _Budget) -> None:
    root = folder.joinpath(*CODEX_CACHE)
    installs = [version for market in _folders(root, found, CODEX) for plugin in _folders(market, found, CODEX)
                for version in _folders(plugin, found, CODEX)]
    if len(installs) > MAX_INSTALLS:
        found.not_checked.append(NotChecked(CODEX, "", str(root), f"it holds more than {MAX_INSTALLS} plugins; "
                                                                  "only the first were read"))
    for install in installs[:MAX_INSTALLS]:
        name = f"{install.parent.name}@{install.parent.parent.name} {install.name}"
        if not inside(install, root):
            found.not_checked.append(NotChecked(CODEX, name, str(install), "it is a link to a folder elsewhere: read "
                                                                           "it yourself"))
            continue
        plugin = _Plugin(CODEX, name, install, {"PLUGIN_ROOT": str(install)}, found, budget)
        manifest, manifest_path, legacy = None, install, False
        for parts in CODEX_MANIFESTS:
            candidate = install.joinpath(*parts)
            if os.path.lexists(candidate):
                manifest, manifest_path, legacy = plugin.read(candidate), candidate, parts[0] != "plugin.json"
                break
        manifest = manifest if isinstance(manifest, dict) else {}
        plugin.server_file(install / AGENT_PLUGIN_MCP)
        if "apps" in manifest:
            plugin.not_checked(manifest_path, "its \"apps\" file (the MCP servers it maps) is not read")
        extensions = manifest.get("extensions")
        openai = extensions.get("com.openai") if isinstance(extensions, dict) else None
        if isinstance(openai, dict) and "hooks" in openai:
            plugin.declared_hooks(openai["hooks"], manifest_path)
        elif legacy and "hooks" in manifest:
            plugin.declared_hooks(manifest["hooks"], manifest_path)
        else:
            plugin.hook_file(install.joinpath(*HOOKS_FILE))
        plugin.finish()


# ---- all of them ---------------------------------------------------------------------------------------------

def installed(environ: Mapping[str, str] | None = None, platform: str | None = None,
              disabled: frozenset[str] = frozenset()) -> Installed:
    """Every plugin and extension installed for this account that doctor reads, and what each starts.

    `disabled`: the Claude Code plugin ids the user's own settings switch off (said beside each, as a project
    can switch one on again). Read-only; never raises for what a file holds.
    """
    environ = os.environ if environ is None else environ
    platform = platform or sys.platform
    found, budget = Installed(), _Budget()
    _claude(environ, platform, found, budget, disabled)
    user = home.user_folder(environ, platform)
    separator = "\\" if platform == "win32" else "/"
    if user is not None:
        _extensions(GEMINI, user.joinpath(*GEMINI_EXTENSIONS), GEMINI_MANIFEST,
                    {"extensionPath": "", "/": separator}, found, budget)
        _extensions(QWEN, user.joinpath(*QWEN_EXTENSIONS), QWEN_MANIFEST,
                    {"extensionPath": "", "/": separator, "pathSeparator": separator}, found, budget)
    from . import codex_config, copilot_config  # here: only their folders are needed

    copilot = copilot_config.copilot_home(environ, platform)
    if copilot is not None:
        _copilot(copilot, found, budget)
    codex = codex_config.codex_home(environ, platform)
    if codex is not None:
        _codex(codex, found, budget)
    return found
