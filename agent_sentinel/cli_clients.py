"""`agent-sentinel clients`: list the MCP client configurations found on this machine and in this folder.

Read-only. For each configuration file that exists: the client, the path,
and how many of its servers are protected (wrapped), protected through the
bridge (a remote server that wrap --bridge put behind the proxy), not
protected, remote (not behind the proxy) or broken (wrapping.status_of; for a
project's configuration, with its project folder). For Claude Desktop, the Desktop
Extensions beside it, which cannot be wrapped, and a warning when there are
two configuration files and it is not clear which one the app reads. And for
each server, what doctor's launch checks find in its command
(cli_doctor.launch_lines: known-bad packages, typosquats, risky commands),
and a line for an entry that starts the proxy with a package runner that
fetches the name agent-sentinel, which on PyPI is another project's, or
fetches agent-sentinel-mcp while the project is not published there
(wrapping.runner_problem): such an entry looks wrapped and is counted as
broken. And a line for a wrapped entry that lets through methods outside
the MCP method table or extensions the proxy does not implement (proxy
--allow-method, --allow-extension; wrapping.lets_through), with their
names: each one widens what passes. And for an entry that wrap --bridge
wrote, a line with the bridge's version and the remote address (any
credential masked), or why it is not protected (bridge.state_of). Last, tool
names that are equal or look alike across two wrapped servers of one client,
read from their pins files (cli_doctor.collision_lines): a report only.
"""

from __future__ import annotations

import argparse
import os
from collections import Counter
from pathlib import Path
from typing import Any

from . import bridge, clients
from .cli_common import EXIT_OK, shown_path
from .cli_doctor import collision_lines, launch_lines
from .clients import CLIENTS, Location
from .config_file import ConfigError, read_config
from .textutil import printable
from .wrapping import command_line, lets_through, read_proxy_command, runner_problem, status_of

HELP = "list the MCP client configurations on this machine and in this folder, and how many servers are protected"
DESCRIPTION = (
    "List the MCP client configurations agent-sentinel knows about, on this machine and in the current folder "
    "(the project), with how many of their servers are protected. Nothing is changed."
)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    pass


def server_counts(servers: Any, project: Path | None = None) -> Counter:
    """How many entries are protected, bridged, unprotected (monitor mode included), remote and broken
    (wrapping.status_of).

    `project` is the project folder of a project's configuration, None for a user's own.
    """
    return Counter(status_of(entry, project) for entry in (servers.values() if isinstance(servers, dict) else ()))


def describe_counts(counts: Counter) -> str:
    total = sum(counts.values())
    parts = [f"{counts[kind]} {words}" for kind, words in (
        ("protected", "protected"), ("bridged", "protected through the bridge"), ("unprotected", "NOT protected"),
        ("remote", "remote (NOT protected)"), ("broken", "broken"),
    ) if counts[kind]]
    return f"{total} server(s)" + (": " + ", ".join(parts) if parts else "")


def run(args: argparse.Namespace) -> int:
    locations = clients.all_locations()
    found = [location for location in locations if location.path.is_file()]
    missing = [location for location in locations if not location.path.is_file()]
    if found:
        print("MCP client configurations found:")
        groups: dict[str, list[tuple[str, str]]] = {}
        for location in found:
            for name, pins in _print_location(location):
                label = name if sum(1 for other in found if other.client == location.client) == 1 else \
                    f"{name} ({location.path.name})"
                groups.setdefault(location.client, []).append((label, pins))
        collisions = collision_lines(groups)
        if collisions:
            print("\nTool names across the servers of one client (from their pins files):")
            for line in collisions:
                print(f"  {line.level}: {line.text}")
    else:
        print("No MCP client configuration was found.")
    desktops = [location for location in found if location.client == "claude-desktop"]
    if len(desktops) > 1:
        print("\nWarning: Claude Desktop has more than one configuration file. The Microsoft Store app reads the copy "
              "under Packages; Settings > Developer > Edit Config opens the one under AppData. wrap asks you to choose "
              "with --config.")
    if missing:
        print("\nAlso looked for (not found):")
        for location in missing:
            print(f"  {_title(location):24} {shown_path(location.path)}")
    print("\nTo protect a client's servers (it shows the change first):")
    print("  agent-sentinel wrap --client NAME --policy POLICY")
    print("Other clients (Claude Code user scope, Codex, Cline, Antigravity, ...): print an entry to paste with")
    print("  agent-sentinel wrap --client codex --policy POLICY --name NAME -- <server command>")
    return EXIT_OK


def _title(location: Location) -> str:
    scope = " (project)" if location.scope == "project" else ""
    return f"{location.client}{scope}"


def _print_location(location: Location) -> list[tuple[str, str]]:
    """Print one configuration; return its wrapped servers that keep a pins file: [(name, pins file)]."""
    print(f"  {_title(location):24} {shown_path(location.path)}")
    if location.note:
        print(f"  {'':24} {location.note}")
    try:
        config = read_config(location.path, comments=CLIENTS[location.client].comments)
    except ConfigError as exc:
        print(f"  {'':24} cannot be read: {printable(str(exc).splitlines()[0], limit=200)}")
        return []
    try:
        key, servers = clients.servers_in(location.client, config.document)
    except ValueError as exc:
        print(f"  {'':24} cannot be read: {exc}")
        return []
    if not isinstance(servers, dict):
        print(f"  {'':24} \"{key}\" is not an object")
        return []
    pinned: list[tuple[str, str]] = []
    project = clients.project_folder(location.path) if location.scope == "project" else None
    print(f"  {'':24} {describe_counts(server_counts(servers, project))}")
    for name, entry in servers.items():
        words = command_line(entry)
        proxy = read_proxy_command(words) if words is not None else None
        unpublished = runner_problem(proxy) if proxy is not None else None
        if unpublished:  # counted as broken above; this says why, since the entry looks wrapped
            print(f"  {'':24} {printable(name, limit=60)}: fail: the program that starts the proxy, "
                  f"{printable(proxy.launcher[0], limit=200)}, {unpublished}")
        bridged = bridge.state_of(entry, proxy.server) if proxy is not None else None
        if bridged is not None:
            level, text = ("fail", f"NOT protected: {bridged.problem}") if bridged.problem else (
                "ok", bridged.protected_text())
            print(f"  {'':24} {printable(name, limit=60)}: {level}: {text}")
        widened = lets_through(proxy) if proxy is not None else None
        if widened:
            print(f"  {'':24} {printable(name, limit=60)}: warn: {widened}")
        pins = proxy.value("--pins") if proxy is not None and not proxy.has("--no-pins") else None
        if pins:  # read as the proxy reads it; collision_lines reads only a full local path
            pinned.append((str(name), os.path.expanduser(pins)))
        for line in launch_lines(proxy.server if proxy is not None else words or []):
            print(f"  {'':24} {printable(name, limit=60)}: {line.level}: {line.text}")
    if location.client == "claude-desktop":
        extensions = clients.desktop_extensions(location.path)
        if extensions:
            print(f"  {'':24} {len(extensions)} Desktop Extension(s), which cannot be wrapped: "
                  + ", ".join(printable(name, limit=40) for name in extensions[:10])
                  + (" ..." if len(extensions) > 10 else ""))
    return pinned
