"""`doctor --save-baseline FILE` and `doctor --baseline FILE`: notice what was added to the configurations, or changed.

Malware and worms add MCP servers and hooks to client configurations
(SANDWORM_MODE), and an approved configuration can change later without a
prompt (MCPoison). doctor --save-baseline records what the configurations
hold now; doctor --baseline compares with that record and fails (exit 1)
on anything added, changed or removed, and says which by name only.

What is recorded, each as an HMAC-SHA256 under a random key kept in the file:

    every MCP configuration doctor checks: each member of each server entry
        ("command", "args", "type", "url", "cwd", ...), with "env" and "headers"
        reduced to their sorted NAMES: a new token value changes nothing,
        a new variable does
    Claude Code's settings files (claude_settings: the user's, and the
    project's in the current folder):
        "hooks", one item per event (every matcher and command of it)
        "env", one item per variable (its value: ANTHROPIC_BASE_URL and the like)
        "permissions", one item per member (allow, deny, ask, defaultMode, ...)
        the switches and command-running settings of SETTINGS_KEYS
        (enableAllProjectMcpServers, statusLine, apiKeyHelper, enabledPlugins, ...)
    Claude Code's own ~/.claude.json (claude_state_items): the servers
        `claude mcp add` writes there, the user's and each project's, member
        by member as above, and each project's switches that let its
        .mcp.json servers in (PROJECT_SWITCHES); nothing else of that file,
        which changes at every start
    the plugins and extensions installed (plugin_items, plugins.installed):
        every file of each one's folder (a path, a size and a SHA-256 each),
        each server it starts and each hook, monitor and language server it
        has its host run
    the other hosts' hook files of this account and this folder
        (hook_file_items, cli_doctor.host_hook_files): "hooks", one item per
        event, and the members that switch hooks off (HOOK_SWITCHES)

A value is never written to the file and never printed. The key makes a
weak value (a short password in "env") costly to guess from the file, but
not impossible: keep the baseline where only you can read it (it is written
0600 on POSIX). Run doctor --baseline from the folder the baseline was saved
in, with the same --config files: a project's configuration is found there.

The file:

    {"agent_sentinel_baseline": 1, "saved": "2026-11-20T12:00:00Z", "key": "<64 hex>",
     "items": [{"where": ["config", "C:/work/app/.mcp.json", "server", "files", "args"], "hmac": "<64 hex>"}, ...]}
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import jsonutil
from .errors import CommandError
from .filelock import replace_file
from .textutil import printable

BASELINE_VERSION = 1
MAX_BASELINE_BYTES = 16 * 1024 * 1024
MAX_ITEMS = 100_000
MAX_WHERE_PARTS = 6
MAX_NAME_CHARS = 4096
# The members of a Claude Code settings file that are recorded whole (besides "hooks", "env" and "permissions"):
# the switches that let servers and hooks in or out, the settings that run a command (statusLine, apiKeyHelper
# and the other helpers), plugins (they bring hooks and servers) and the sandbox.
SETTINGS_KEYS = (
    "enableAllProjectMcpServers", "disableAllHooks", "enabledMcpjsonServers", "disabledMcpjsonServers",
    "allowedMcpServers", "deniedMcpServers", "statusLine", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport",
    "gcpAuthRefresh", "otelHeadersHelper", "fileSuggestion", "enabledPlugins", "extraKnownMarketplaces", "sandbox",
)
# Server members recorded by name only.
NAMES_ONLY = ("env", "headers")
# The per-project switches of Claude Code's ~/.claude.json that let a project's .mcp.json servers in, recorded
# when they are set (a project opened for the first time has them empty, and adds nothing).
PROJECT_SWITCHES = ("enabledMcpjsonServers", "disabledMcpjsonServers", "enableAllProjectMcpServers")
MAX_PROJECTS = 10_000
# The members of another host's hooks or settings file, besides "hooks", that switch its hooks off or on.
HOOK_SWITCHES = ("hooksConfig", "disableAllHooks", "features.hooks")  # the last: Codex's [features] hooks
# How much of a plugin's folder is read for its digest: past these, files are counted, not read.
MAX_FOLDER_FILES = 5_000
MAX_FOLDER_BYTES = 64 * 1024 * 1024
MAX_FOLDER_ENTRIES = 50_000  # files and folders walked, read or not
MAX_HOOK_FILE_BYTES = 4 * 1024 * 1024
_HEX64 = frozenset("0123456789abcdef")

Where = tuple[str, ...]


@dataclass
class Baseline:
    key: bytes
    items: dict[Where, str] = field(default_factory=dict)
    saved: str = ""


def new_key() -> bytes:
    return secrets.token_bytes(32)


def _digest(key: bytes, value: Any) -> str:
    """The HMAC of a value written as canonical JSON (keys sorted, ASCII only)."""
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    except (TypeError, ValueError, RecursionError):
        text = repr(value)
    return hmac.new(key, text.encode("ascii", "backslashreplace"), hashlib.sha256).hexdigest()


def _name(value: Any) -> str:
    """A part of an item's "where": the text itself, or "sha256:<hex>" of one longer than MAX_NAME_CHARS."""
    text = str(value)
    if len(text) <= MAX_NAME_CHARS:
        return text
    return "sha256:" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def config_items(key: bytes, path: str, servers: Any) -> dict[Where, str]:
    """The items of one MCP configuration: each member of each server entry (env and headers by name only)."""
    items: dict[Where, str] = {}
    path = _name(path)
    if not isinstance(servers, dict):
        items[("config", path, "servers")] = _digest(key, servers)
        return items
    for name, entry in servers.items():
        where = ("config", path, "server", _name(name))
        if not isinstance(entry, dict):
            items[(*where, "(entry)")] = _digest(key, entry)
            continue
        for member, value in entry.items():
            if member in NAMES_ONLY and isinstance(value, dict):
                value = sorted(str(variable) for variable in value)
            items[(*where, _name(member))] = _digest(key, value)
    return items


def settings_items(key: bytes, path: str, document: dict[str, Any] | None, error: str | None) -> dict[Where, str]:
    """The items of one Claude Code settings file (see the module docstring)."""
    path = _name(path)
    if document is None:
        return {("settings", path, "(cannot be read)"): _digest(key, error or "")}
    items: dict[Where, str] = {("settings", path, "(file)"): _digest(key, "present")}
    hooks = document.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            items[("settings", path, "hooks", _name(event))] = _digest(key, groups)
    elif hooks is not None:
        items[("settings", path, "hooks")] = _digest(key, hooks)
    env = document.get("env")
    if isinstance(env, dict):
        for name, value in env.items():
            items[("settings", path, "env", _name(name))] = _digest(key, value)
    elif env is not None:
        items[("settings", path, "env")] = _digest(key, env)
    permissions = document.get("permissions")
    if isinstance(permissions, dict):
        for name, value in permissions.items():  # allow, deny, ask, defaultMode, additionalDirectories, ...
            items[("settings", path, "permissions", _name(name))] = _digest(key, value)
    elif permissions is not None:
        items[("settings", path, "permissions")] = _digest(key, permissions)
    for name in SETTINGS_KEYS:
        if name in document:
            items[("settings", path, name)] = _digest(key, document[name])
    return items


def claude_state_items(key: bytes, path: str, document: dict[str, Any] | None,
                       error: str | None) -> dict[Where, str]:
    """The items of Claude Code's ~/.claude.json: its servers (the user's, and each project's), and the switches.

    Only these are recorded: the rest of the file changes at every start.
    A project's servers are named "PATH (project FOLDER)".
    """
    path = _name(path)
    if document is None:
        return {("config", path, "(cannot be read)"): "0" * 64}
    items = config_items(key, path, document.get("mcpServers", {}))
    projects = document.get("projects", {})
    if not isinstance(projects, dict):
        items[("settings", path, "projects")] = _digest(key, projects)
        return items
    for count, (folder, project) in enumerate(projects.items()):
        where = _name(f"{path} (project {folder})")
        if count >= MAX_PROJECTS:
            items[("settings", path, "(more projects than a baseline keeps)")] = _digest(key, len(projects))
            break
        if not isinstance(project, dict):
            items[("settings", where, "(entry)")] = _digest(key, project)
            continue
        items.update(config_items(key, where, project.get("mcpServers", {})))
        for name in PROJECT_SWITCHES:
            if project.get(name):
                items[("settings", where, name)] = _digest(key, project[name])
    return items


def plugin_items(key: bytes, found: Any) -> dict[Where, str]:
    """The items of what installed plugins and extensions bring (plugins.Installed): each plugin's files,
    each MCP server one starts (its entry, with env and headers by name only, or its bundle), each hook,
    monitor and language server one has its host run (one item per kind and name: every command of it), and
    each hooks file doctor does not read (its bytes).

    A plugin that updates in place keeps its name and its hooks file and changes the script a hook runs:
    the digest of its folder is what notices that.
    """
    items: dict[Where, str] = {}
    for host, plugin, folder in found.plugins:
        items[("plugin", _name(host), _name(plugin), "(files)")] = folder_digest(key, folder)
    for server in found.servers:
        entry = server.entry
        if isinstance(entry, dict):
            entry = {member: sorted(str(variable) for variable in value)
                     if member in NAMES_ONLY and isinstance(value, dict) else value for member, value in entry.items()}
        where = ("plugin", _name(server.host), _name(server.plugin), "server", _name(server.name))
        items[where] = _digest(key, {"entry": entry, "bundle": server.bundle})
    commands: dict[Where, list[list[str]]] = {}
    for hook in found.hooks:
        where = ("plugin", _name(hook.host), _name(hook.plugin), _name(hook.kind), _name(hook.event))
        commands.setdefault(where, []).append([hook.command, hook.url, hook.shell])
    for where, run in commands.items():
        items[where] = _digest(key, sorted(run))
    for host, plugin, path in found.unread_hooks:
        items[("plugin", _name(host), _name(plugin), "hooks file", _name(path))] = _file_digest(key, path)
    return items


def hook_file_items(key: bytes, host: str, path: str, document: Any, error: str | None) -> dict[Where, str]:
    """The items of one hooks or settings file of another host than Claude Code (Codex, GitHub Copilot, Cursor,
    Gemini CLI, Qwen Code): its "hooks", one item per event, and the members that switch hooks off."""
    where = ("hooks", _name(host), _name(path))
    if error is not None or not isinstance(document, dict):
        return {(*where, "(cannot be read)"): _digest(key, "unreadable")}
    items: dict[Where, str] = {(*where, "(file)"): _digest(key, "present")}
    hooks = document.get("hooks")
    if isinstance(hooks, dict):
        for event, entries in hooks.items():
            items[(*where, _name(event))] = _digest(key, entries)
    elif "hooks" in document:
        items[(*where, "hooks")] = _digest(key, hooks)
    for member in HOOK_SWITCHES:
        if member in document:
            items[(*where, member)] = _digest(key, document[member])
    return items


def folder_digest(key: bytes, folder: str) -> str:
    """The HMAC of a folder's files: each one's path in it, size and SHA-256, in order, links not followed.

    At most MAX_FOLDER_FILES files and MAX_FOLDER_BYTES bytes are read and MAX_FOLDER_ENTRIES entries walked;
    what is past them is counted, so that a folder that grows still changes its digest.
    """
    listed: list[tuple[str, int, str]] = []
    total = walked = not_read = 0
    for root, folders, files in os.walk(folder, followlinks=False):
        folders.sort()
        walked += len(folders) + len(files)
        if walked > MAX_FOLDER_ENTRIES:
            not_read += len(files)
            folders.clear()
            continue
        for name in sorted(files):
            path = os.path.join(root, name)
            relative = os.path.relpath(path, folder).replace(os.sep, "/")
            try:
                if os.path.islink(path):
                    listed.append((relative, -1, "link to " + os.readlink(path)))
                    continue
                size = os.path.getsize(path)
                if len(listed) >= MAX_FOLDER_FILES or total + size > MAX_FOLDER_BYTES:
                    not_read += 1
                    continue
                with open(path, "rb") as stream:
                    listed.append((relative, size, hashlib.sha256(stream.read(size + 1)).hexdigest()))
                total += size
            except OSError:
                listed.append((relative, -1, "(cannot be read)"))
    return _digest(key, {"files": listed, "not read": not_read})


def _file_digest(key: bytes, path: str) -> str:
    """The HMAC of a file's bytes (at most MAX_HOOK_FILE_BYTES), or of "unreadable"."""
    try:
        with open(path, "rb") as stream:
            return hmac.new(key, stream.read(MAX_HOOK_FILE_BYTES + 1), hashlib.sha256).hexdigest()
    except OSError:
        return _digest(key, "unreadable")


# ---- the file ------------------------------------------------------------------------------------

def save(path: Path, baseline: Baseline) -> None:
    """Write the baseline atomically, readable by its owner only. Raises CommandError."""
    if len(baseline.items) > MAX_ITEMS:
        raise CommandError(f"the configurations hold more than {MAX_ITEMS} items, more than a baseline keeps")
    document = {
        "agent_sentinel_baseline": BASELINE_VERSION,
        "saved": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key": baseline.key.hex(),
        "items": [{"where": list(where), "hmac": digest} for where, digest in sorted(baseline.items.items())],
    }
    if not path.parent.is_dir():
        raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another file")
    try:
        replace_file(path, (json.dumps(document, indent=1, ensure_ascii=True) + "\n").encode("ascii"))
    except OSError as exc:
        raise CommandError(f"cannot write the baseline {path}: {exc.strerror or exc}") from exc


def load(path: Path) -> Baseline:
    """Read a baseline strictly. CommandError when it cannot be read or is not one."""
    try:
        if os.path.getsize(path) > MAX_BASELINE_BYTES:
            raise CommandError(f"{path} is larger than {MAX_BASELINE_BYTES} bytes, which no baseline is")
        data = jsonutil.loads(path.read_bytes().decode("utf-8-sig"))
    except FileNotFoundError:
        raise CommandError(f"there is no baseline at {path}; save one with doctor --save-baseline FILE") from None
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CommandError(f"cannot read the baseline {path}: {printable(exc, limit=200)}") from None
    problem = _problem(data)
    if problem:
        raise CommandError(f"{path} is not a baseline doctor can use: {problem}")
    items = {tuple(item["where"]): item["hmac"] for item in data["items"]}
    return Baseline(bytes.fromhex(data["key"]), items, data["saved"])


def _problem(data: Any) -> str | None:
    if not isinstance(data, dict) or set(data) != {"agent_sentinel_baseline", "saved", "key", "items"}:
        return "expected an object with agent_sentinel_baseline, saved, key and items"
    if data["agent_sentinel_baseline"] != BASELINE_VERSION or type(data["agent_sentinel_baseline"]) is not int:
        return f"its version is not {BASELINE_VERSION}"
    if not isinstance(data["saved"], str) or len(data["saved"]) > 64:
        return "\"saved\" is not a time"
    if not _hex64(data["key"]):
        return "\"key\" is not 64 hex digits"
    items = data["items"]
    if not isinstance(items, list) or len(items) > MAX_ITEMS:
        return f"\"items\" is not a list of at most {MAX_ITEMS}"
    for item in items:
        if not isinstance(item, dict) or set(item) != {"where", "hmac"} or not _hex64(item["hmac"]):
            return "an item is not {\"where\": [...], \"hmac\": <64 hex>}"
        where = item["where"]
        if (not isinstance(where, list) or not 2 <= len(where) <= MAX_WHERE_PARTS
                or not all(isinstance(part, str) and len(part) <= MAX_NAME_CHARS for part in where)):
            return "an item's \"where\" is not a short list of names"
    return None


def _hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX64


# ---- comparing -------------------------------------------------------------------------------------

def changes(old: dict[Where, str], new: dict[Where, str]) -> list[tuple[str, Where]]:
    """("added" | "changed" | "removed", where) for each item that differs, in a stable order."""
    found = [("added" if where not in old else "changed", where)
             for where, digest in new.items() if old.get(where) != digest]
    found += [("removed", where) for where in old if where not in new]
    return sorted(found, key=lambda change: (change[1], change[0]))


def described(found: list[tuple[str, Where]]) -> list[str]:
    """One printable line per server or setting that differs, naming what differs and never a value.

    The members of one server are said together: "changed server 'files' in C:/x/.mcp.json: args, env".
    """
    by_server: dict[tuple[str, Where], list[str]] = {}
    lines = []
    for change, where in found:
        if where[0] == "config" and len(where) == 5:
            by_server.setdefault((change, where[:4]), []).append(where[4])
        elif where[0] == "plugin" and len(where) >= 4:
            lines.append(_plugin_line(change, where))
        elif where[0] == "hooks" and len(where) == 4:
            lines.append(_hook_file_line(change, where))
        else:
            lines.append(_setting_line(change, where))
    for (change, where), members in by_server.items():
        _, path, _, name = where
        target = "to" if change == "added" else "from" if change == "removed" else "in"
        lines.append(f"{change} server '{printable(name, limit=80)}' {target} {printable(path, limit=300)}: "
                     + ", ".join(printable(member, limit=60) for member in members[:20])
                     + (" ..." if len(members) > 20 else ""))
    return sorted(lines)


def _setting_line(change: str, where: Where) -> str:
    kind, path, *names = where
    what = " ".join(printable(name, limit=80) for name in names) or "(file)"
    target = "to" if change == "added" else "from" if change == "removed" else "in"
    return f"{change} {what} {target} {printable(path, limit=300)}" + (" (servers)" if kind == "config" else "")


def _plugin_line(change: str, where: Where) -> str:
    _, host, plugin, *names = where
    who = f"{printable(host, limit=40)} plugin '{printable(plugin, limit=120)}'"
    if names == ["(files)"]:
        return f"{change} {who}" if change != "changed" else f"changed the files of {who}"
    what = " ".join(printable(name, limit=80) for name in names)
    return f"{change} {what} of {who}"


def _hook_file_line(change: str, where: Where) -> str:
    _, host, path, member = where
    if member == "(file)":
        return f"{change} {printable(path, limit=300)} ({printable(host, limit=40)} hooks file)"
    target = "to" if change == "added" else "from" if change == "removed" else "in"
    return f"{change} {printable(member, limit=80)} {target} {printable(path, limit=300)} ({printable(host, limit=40)} hooks)"
