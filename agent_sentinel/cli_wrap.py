"""`agent-sentinel wrap`: put the proxy in front of the servers in an MCP client's configuration.

    agent-sentinel wrap --client claude-desktop --policy policy.json            show what would change
    agent-sentinel wrap --client claude-desktop --policy policy.json --apply    change it (after a backup)
    agent-sentinel wrap --client codex --policy policy.json --name files -- npx -y some-server
                                                                                 print an entry to paste

Without a server command, wrap edits a client's configuration file (the
clients that keep plain JSON: see clients.py). Each stdio server entry gets
the proxy in front of it (see wrapping.py), with absolute --policy, --audit,
--pins (one file per server) and --name, and a --pass-env for each name in
its "env" (and --contain, with wrap --contain: see containment.py). With
wrap --approve-with, each also gets the proxy's --approve-with, so that a
person is asked about the calls the policy says "ask" for; without it the
proxy refuses them. The values are the proxy's (dialog, elicitation,
command:PROGRAM) and are checked by the proxy's own function; a command's
program is written as its full path, and is refused for a project's
configuration when it lies inside the project. With wrap --allow-method
and --allow-extension, each gets the proxy's options of those names, for a
server that needs an MCP extension: the values are the proxy's, checked by
the proxy's own functions (never tasks, at most 32 of each). Remote
servers, entries already wrapped, and Claude Desktop
Extensions are listed and left alone: none of them can be wrapped. With
wrap --bridge, each remote server that is read with certainty is first
turned into a stdio entry that starts the bridge (bridge.py: mcp-remote at
one exact version, with npx), and that entry is wrapped; any other is
listed with the reason. --bridge-allow-http lets an http:// address be
bridged too (mcp-remote's --allow-http). Before it writes, wrap checks that
unwrap gives the remote entry back exactly. One
thing is offered for an entry that is wrapped already: when it has no
--session-group (0.5.0 wrote none), wrap shows the option as a change to
that entry, and --apply adds it (wrapping.add_session_group). In a
project's configuration (cli_doctor.config_scope), a Python that imports
agent_sentinel only without -I (a pip --user install) is not written in:
the client starts it in the project, which could hold an agent_sentinel
folder of its own (wrapping.launcher_problem).

By default nothing is written: wrap prints what it would change, entry by
entry, as a diff in which env values are never shown. --apply writes, after
copying the file to a timestamped backup beside it, and replaces the file in
one step (config_file.py). The rest of the file is kept byte for byte.

With a server command after "--", nothing is edited: wrap prints the entry
to paste, or the command to run, for that client. That is the way for
clients whose configuration agent-sentinel does not edit (Codex, Cline,
Antigravity, Claude Code's user scope, and any other).

`unwrap` (cli_unwrap.py) takes the proxy out again.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from . import __version__, bridge, clients, control_plane, home, mcp_proxy
from .approvers import COMMAND_PREFIX, ApprovalBackend, CommandApprover
from .cli_common import (
    EXIT_ERROR,
    EXIT_OK,
    INSTALL_COMMAND,
    CommandError,
    full_path,
    load_policy,
    shown_command,
    shown_path,
)
from .cli_doctor import asking_lines, config_scope, inside_project, launch_lines, project_of
from .clients import CLIENTS
from .config_file import ConfigFile, edited_text, read_config, write_config
from .launch import without_address_credentials
from .leaks import redact_value
from .policy import Policy
from .textutil import printable
from .wrapping import (
    ProxyCommand,
    ProxySettings,
    PythonCheck,
    WrapError,
    add_session_group,
    check_python,
    command_line,
    extras_text,
    kind_of,
    launcher_problem,
    pins_file,
    proxy_command_of,
    runner_problem,
    server_label,
    unwrap_entry,
    wrap_entry,
)

HELP = "put the proxy in front of each server in a client's configuration (shows a diff; writes with --apply)"
DESCRIPTION = (
    "Put the proxy in front of every stdio server in an MCP client's configuration. Prints what would change; "
    "--apply writes it, after a backup. With a server command after '--', prints an entry to paste instead."
)
EPILOG = """\
clients:
  claude-desktop, cursor (add --project for .cursor/mcp.json), vscode (.vscode/mcp.json),
  claude-code (.mcp.json), windsurf, copilot (~/.copilot/mcp-config.json; add --project for
  .github/mcp.json): their configuration is edited.
  cline, antigravity, codex, other: an entry to paste is printed (give the server command after --).

examples:
  agent-sentinel wrap --client claude-desktop --policy C:/Users/me/.agent-sentinel/policy.json
  agent-sentinel wrap --client claude-desktop --policy C:/Users/me/.agent-sentinel/policy.json --apply
  agent-sentinel wrap --client claude-desktop --policy POLICY --approve-with dialog --apply
  agent-sentinel wrap --client cursor --policy POLICY --bridge --apply      remote servers too, through mcp-remote
  agent-sentinel wrap --client codex --policy policy.json --name files -- npx -y some-mcp-server@1.2.3
"""
USAGE = """agent-sentinel wrap --client NAME [--config FILE | --project] --policy POLICY [--audit FILE]
                           [--pins-dir DIR] [--new-entries withhold] [--server NAME ...]
                           [--approve-with BACKEND ...] [--monitor]
                           [--contain] [--session-group NAME | --no-session-group]
                           [--allow-method METHOD ...] [--allow-extension ID ...]
                           [--bridge [--bridge-allow-http]] [--apply]
       agent-sentinel wrap --client NAME --policy POLICY --name NAME [--audit FILE] [--pins-dir DIR]
                           [--new-entries withhold] [--approve-with BACKEND ...] [--monitor] [--contain]
                           [--session-group NAME | --no-session-group]
                           [--allow-method METHOD ...] [--allow-extension ID ...] -- SERVER_COMMAND ..."""
TAKES_SERVER_COMMAND = True
HIDDEN = "<value not shown>"
BRIDGED = "bridged and wrapped"  # what the diff calls a remote entry wrap --bridge changes (Step.done)
BRIDGE_NOTE = (
    f"Remote servers are bridged with npx -y {bridge.SPEC}: the proxy checks every message between the client and "
    "the remote server. TLS and sign-in are the bridge's, which keeps its tokens in its own folder (~/.mcp-auth). "
    "npx downloads the bridge from the npm registry at its first start, so node, npx, the registry and "
    f"{bridge.PACKAGE} are trusted too. Header values are moved into the entry's env, never into its arguments."
)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--client", required=True, choices=tuple(CLIENTS), help="the MCP client")
    add_config_arguments(parser)
    parser.add_argument("--policy", required=True, metavar="POLICY", help="the policy every wrapped server uses")
    parser.add_argument("--audit", metavar="FILE",
                        help="the audit log (default: audit.jsonl in the agent-sentinel home folder)")
    parser.add_argument("--pins-dir", metavar="DIR",
                        help="the folder for the pins files, one per server (default: pins in the home folder)")
    parser.add_argument("--new-entries", choices=mcp_proxy.NEW_ENTRIES_MODES, default=mcp_proxy.NEW_ENTRIES_PIN,
                        help="start the proxies with --new-entries withhold: a tool, prompt or template that first "
                             "appears after a server's pins file was written is held back until pins accept takes "
                             "it (default: pin, which pins it and lets it through)")
    parser.add_argument("--server", action="append", default=[], metavar="NAME",
                        help="wrap only this server (repeat for more; default: every one)")
    parser.add_argument("--approve-with", type=_approver, action="append", default=[], metavar="BACKEND",
                        help="start the proxies with --approve-with BACKEND, so that a person is asked about the "
                             "calls the policy says \"ask\" for: dialog, elicitation or command:PROGRAM, as the proxy "
                             "takes them (repeat it to give a fallback). Without it, the proxies refuse those calls")
    parser.add_argument("--monitor", action="store_true",
                        help="start the proxies in monitor mode: log what would be blocked, block nothing")
    parser.add_argument("--contain", action="store_true",
                        help="start the proxies with --contain: each server, and the processes it starts, end with "
                             "its proxy (cleanup, not isolation: it still runs as you and can read your files)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--session-group", type=mcp_proxy._session_group, metavar="NAME",
                       help="the proxies' --session-group, the same for every server, so that the flow rules see "
                            "what each server of this client delivered (default: the client's name)")
    group.add_argument("--no-session-group", action="store_true",
                       help="give the proxies no session group: each server's flow marks stay its own")
    parser.add_argument("--allow-method", type=mcp_proxy._extra_method, action="append", default=[], metavar="METHOD",
                        help="start the proxies with --allow-method METHOD: let this method through although it is "
                             "outside the MCP method table, such as an extension's skills/list (repeat it for more, "
                             f"at most {mcp_proxy.protocol.MAX_EXTRA_NAMES}; never a method of tasks). It widens "
                             "what passes: name the one server that needs it with --server")
    parser.add_argument("--allow-extension", type=mcp_proxy._extra_extension, action="append", default=[],
                        metavar="ID",
                        help="start the proxies with --allow-extension ID: leave this extension, such as "
                             "io.modelcontextprotocol/skills, in both sides' capabilities although the proxy does "
                             f"not implement it (repeat it for more, at most {mcp_proxy.protocol.MAX_EXTRA_NAMES}; "
                             "never tasks). Its methods need --allow-method")
    parser.add_argument("--bridge", action="store_true",
                        help=f"put each remote server (url) behind the proxy too, through the stdio bridge "
                             f"{bridge.SPEC}, which npx downloads from the npm registry at its first start; an entry "
                             "that is not read with certainty is left alone, with the reason")
    parser.add_argument("--bridge-allow-http", action="store_true",
                        help="with --bridge: bridge an http:// address too (mcp-remote's --allow-http). Its traffic, "
                             "sign-in tokens included, is not encrypted: only for a network nobody else can read")
    parser.add_argument("--name", metavar="NAME", help="with a server command after '--': the server's name")
    parser.add_argument("--apply", action="store_true",
                        help="write the change (after a backup); without it, only show it")


def _approver(text: str) -> str:
    """One --approve-with value as it is written into the entries, checked by the proxy's own function.

    A command's program is written as its full path. The proxy would look a
    bare name up on the PATH the client gives it, and read a leading "~" as
    the home folder it is started with; neither needs to be what this
    terminal has.
    """
    backend = mcp_proxy._approver(text)
    return COMMAND_PREFIX + backend.program if isinstance(backend, CommandApprover) else text


def add_config_arguments(parser: argparse.ArgumentParser) -> None:
    """The options that choose the configuration file (wrap and unwrap share them)."""
    parser.add_argument("--config", metavar="FILE", help="the configuration file (default: the client's usual one)")
    parser.add_argument("--project", action="store_true",
                        help="cursor: the project's .cursor/mcp.json in this folder, not the user's "
                             "~/.cursor/mcp.json; copilot: the repository's .github/mcp.json, not the user's "
                             "~/.copilot/mcp-config.json")


def run(args: argparse.Namespace) -> int:
    if args.server_command is not None:
        return _print_snippet(args)
    if args.name is not None:
        raise CommandError("--name is for printing an entry: give the server command after '--'")
    config = open_config(args.client, args.config, args.project)
    servers = servers_of(config, args.client)
    names = selected(servers, args.server)
    approvers = _approvers(args.approve_with)
    _keep_approvers_out_of_the_project(approvers, config)
    _check_extras(args)
    if args.bridge_allow_http and not args.bridge:
        raise CommandError("--bridge-allow-http goes with --bridge")
    loaded = _policy(args.policy)
    if loaded is None:
        return EXIT_ERROR
    python = this_python()
    settings = _settings(args, loaded[0], python)
    plan = plan_wrap(config, args.client, servers, names, settings, bridging=args.bridge,
                     allow_http=args.bridge_allow_http)
    _print_header(config, args.client, settings, *loaded, shares=_shares_the_group(plan, settings),
                  approvers=approvers)
    if any(step.done == BRIDGED for step in plan):
        print(BRIDGE_NOTE)
    exposed = control_plane.writable_warning(loaded[1], config.path, "this configuration file")
    if exposed:
        print(f"Warning: {exposed}")
    print_plan(plan)
    if args.client == "claude-desktop":
        _print_extensions(config.path)
    changes = {step.name: step.new for step in plan if step.new is not None}
    if not changes:
        print("\nNothing to wrap.")
        return EXIT_OK
    _warn_about_python(settings.python, python)
    print_diffs(plan, "wrapped")
    if not args.apply:
        print("\nNothing was changed. To make this change, run the same command with --apply.")
        return EXIT_OK
    for folder in make_folders(settings):
        print(f"Created the folder {shown_path(folder)}")
    backup = apply_changes(config, args.client, changes)
    print(f"\nBackup of the original: {shown_path(backup)}")
    grouped = sum(1 for step in plan if step.new is not None and step.done not in (None, BRIDGED))
    bridged = sum(1 for step in plan if step.new is not None and step.done == BRIDGED)
    print(f"Wrote {shown_path(config.path)}: {len(changes) - grouped} server(s) wrapped"
          + (f" ({bridged} of them remote, through the bridge)" if bridged else "")
          + (f", {grouped} given the session group" if grouped else "") + ".")
    print(f"Next: {CLIENTS[args.client].restart}")
    print("Check the result: agent-sentinel doctor"
          + (f" --config {shown_path(config.path)}" if args.config else ""))
    print(f"To undo: agent-sentinel unwrap --client {args.client}"
          + (f" --config {shown_path(config.path)}" if args.config else "")
          + (" --project" if args.project else "") + " --apply   (or copy the backup back)")
    return EXIT_OK


# ---- the configuration file -------------------------------------------------------------------

def open_config(client: str, config: str | None, project: bool) -> ConfigFile:
    """Read the configuration to change: --config, or the client's usual file."""
    if client not in CLIENTS or not CLIENTS[client].editable:
        raise CommandError(clients.snippet_only_message(client))
    if config is not None:
        path = Path(full_path(config))
    else:
        path = clients.target_for(client, project).path
    if clients.is_app_state(path):
        raise CommandError(
            f"{path} is Claude Code's own state file, which agent-sentinel never edits. For Claude Code's user "
            "scope, print a command to run instead:\n"
            "  agent-sentinel wrap --client claude-code --policy POLICY --name NAME -- <server command>"
        )
    return read_config(path, for_writing=True, comments=CLIENTS[client].comments, client=client)


def servers_of(config: ConfigFile, client: str) -> dict[str, Any]:
    try:
        key, servers = clients.servers_in(client, config.document)
    except ValueError as exc:
        raise CommandError(f"{config.path} cannot be changed: {exc}; fix it by hand first") from exc
    if key is None and not servers:  # an empty file holds no server in either form
        key = CLIENTS[client].servers_key
    if key is None:
        # The bare form has no member to change entries in (config_file.edited_text), and a new "mcpServers"
        # would make the file hold both forms.
        raise CommandError(
            f"{config.path} holds its servers at its top level (the bare form {CLIENTS[client].label} also reads), "
            f"which wrap and unwrap do not change. Move the entries under \"{CLIENTS[client].servers_key}\", or "
            f"print an entry to paste:\n  agent-sentinel wrap --client {client} --policy POLICY --name NAME -- "
            "<server command>")
    if key not in config.document:
        raise CommandError(f"{config.path} has no \"{key}\" section, so there is nothing to change")
    if not isinstance(servers, dict):
        raise CommandError(f"in {config.path}, \"{key}\" is not an object ({{ ... }}); fix it by hand first")
    return servers


def selected(servers: dict[str, Any], wanted: list[str]) -> set[str]:
    """The entries to work on: those named with --server, or all."""
    if not wanted:
        return set(servers)
    missing = [name for name in wanted if name not in servers]
    if missing:
        known = ", ".join(printable(name, limit=60) for name in servers) or "none"
        raise CommandError(f"no server named {printable(missing[0], limit=60)!r} in this file; it has: {known}")
    return set(wanted)


def apply_changes(config: ConfigFile, client: str, changes: dict[str, Any]) -> Path:
    """Write the changed entries into the file (after a backup); return the backup's path."""
    text = edited_text(config, CLIENTS[client].servers_key, changes)
    return write_config(config, text)


# ---- deciding ------------------------------------------------------------------------------------

@dataclass
class Step:
    """What happens to one entry."""

    name: str
    old: Any
    new: dict[str, Any] | None  # None: left as it is
    says: str  # one line for the user
    done: str | None = None  # what the diff calls the new entry, when it is not the command's usual word


def _policy(path: str) -> tuple[str, Policy] | None:
    """The policy's full path and the policy, or None (after saying why) if it does not load."""
    policy_path = full_path(path)
    policy = load_policy(policy_path)
    return None if policy is None else (policy_path, policy)


def this_python() -> PythonCheck:
    """How the wrapped entries can start the Python that runs this command (it is started to find out)."""
    if not sys.executable:
        raise CommandError("cannot tell which Python runs agent-sentinel, so the wrapped entries could not start it")
    return check_python(os.path.abspath(sys.executable))


def _settings(args: argparse.Namespace, policy_path: str, python: PythonCheck) -> ProxySettings:
    """The paths every wrapped entry gets, all absolute."""
    folder = None if (args.audit and args.pins_dir) else home.home_folder()
    return ProxySettings(
        python=os.path.abspath(sys.executable),
        policy=policy_path,
        audit=full_path(args.audit) if args.audit else str(home.audit_file(folder)),
        pins_folder=full_path(args.pins_dir) if args.pins_dir else str(home.pins_folder(folder)),
        monitor=args.monitor,
        isolated=python.isolated,
        contain=args.contain,
        session_group=None if args.no_session_group else (args.session_group or args.client),
        approve_with=tuple(args.approve_with),
        allow_methods=tuple(args.allow_method),
        allow_extensions=tuple(args.allow_extension),
        withhold_new_entries=args.new_entries == mcp_proxy.NEW_ENTRIES_WITHHOLD,
    )


def _check_extras(args: argparse.Namespace) -> None:
    """Refuse more --allow-method or --allow-extension values than the proxy starts with, in the proxy's words,
    and a method the method table already has."""
    for option, given in (("--allow-method", args.allow_method), ("--allow-extension", args.allow_extension)):
        if len(given) > mcp_proxy.protocol.MAX_EXTRA_NAMES:
            raise CommandError(f"{option} is given {len(given)} times; at most {mcp_proxy.protocol.MAX_EXTRA_NAMES} "
                               "are accepted")
    # The proxy starts with such a name and warns (an entry written by hand before 0.8.0 may hold one);
    # wrap writes none.
    known = [method for method in args.allow_method if mcp_proxy.protocol.named_in_table(method)]
    if known:
        raise CommandError(f"--allow-method {known[0]}: the MCP method table already has this method, so it needs no "
                           "option: leave it out. --allow-method is for a method outside the table, such as an "
                           "extension's skills/list")


def _approvers(values: list[str]) -> list[ApprovalBackend]:
    """The --approve-with values (each as _approver wrote it) as the proxy would read them from an entry.

    The proxy refuses to start when one is given twice, so wrap refuses to
    write that, in the proxy's words.
    """
    backends = [mcp_proxy._approver(value) for value in values]
    described = [backend.describe() for backend in backends]
    for text in described:
        if described.count(text) > 1:
            raise CommandError(f"--approve-with {printable(text, limit=300)} is given twice")
    return backends


def _keep_approvers_out_of_the_project(approvers: list[ApprovalBackend], config: ConfigFile) -> None:
    """Refuse a command approver whose program is inside the project that a project's configuration belongs to.

    The agent's own tools can often write the project, and whatever can
    rewrite that program approves every call: doctor calls such an entry
    broken (cli_doctor._check_inside_project), so wrap does not write one.
    """
    programs = [approver.program for approver in approvers if isinstance(approver, CommandApprover)]
    if not programs or config_scope(config.path) != "project":
        return
    project = project_of(config.path)
    for program in programs:
        if inside_project(program, project):
            raise CommandError(
                f"the approver program {printable(program, limit=300)} is inside the project folder, where "
                "the agent's own tools may be able to rewrite it to approve every call. Keep it in the "
                "agent-sentinel home folder (or another folder the agent cannot write); nothing was changed"
            )


def make_folders(settings: ProxySettings) -> list[Path]:
    """Create the audit log's folder and the pins folder (owner-only) if they are missing; return those created."""
    created = []
    for folder in (Path(settings.audit).parent, Path(settings.pins_folder)):
        if not folder.is_dir():
            try:
                home.make_private_folder(folder)
            except OSError as exc:
                raise CommandError(
                    f"cannot create the folder {folder}: {exc.strerror or exc}; nothing was changed"
                ) from exc
            created.append(folder)
    return created


def plan_wrap(config: ConfigFile, client: str, servers: dict[str, Any], names: set[str],
              settings: ProxySettings, bridging: bool = False, allow_http: bool = False) -> list[Step]:
    """Decide, entry by entry, what wrap does. Nothing is changed here.

    `bridging`: wrap --bridge (remote entries are bridged when they can be); `allow_http`: --bridge-allow-http.
    """
    taken: set[str] = set()
    for entry in servers.values():  # the names wrapped entries already use
        found = proxy_command_of(entry)
        if found is not None and found.value("--name"):
            taken.add(found.value("--name").lower())
    # A project's configuration: an entry doctor would call broken there (a Python without -I) is not written.
    project = project_of(config.path) if config_scope(config.path) == "project" else None
    plan = []
    for name, entry in servers.items():
        if name in names:
            plan.append(_wrap_step(config, client, name, entry, settings, taken, project, bridging, allow_http))
    return plan


def _wrap_step(config: ConfigFile, client: str, name: str, entry: Any, settings: ProxySettings,
               taken: set[str], project: Path | None = None, bridging: bool = False, allow_http: bool = False) -> Step:
    kind = kind_of(entry)
    if kind == "remote" and not bridging:
        return Step(name, entry, None,
                    "skipped: a remote server; the proxy speaks stdio only, so it stays NOT protected")
    if kind == "remote":
        return _bridge_step(config, client, name, entry, settings, taken, project, allow_http)
    if kind == "broken":
        return Step(name, entry, None, "skipped: the entry has no usable \"command\" and \"args\"")
    found = proxy_command_of(entry)
    if found is not None:
        unpublished = runner_problem(found)
        if unpublished:  # "already wrapped" alone would read as "nothing to do"; doctor calls this entry broken
            return Step(name, entry, None, "skipped: already wrapped, but the program that starts the proxy, "
                                           f"{printable(found.launcher[0], limit=120)}, {unpublished}")
        return _wrapped_already_step(name, entry, settings)
    words = command_line(entry)
    assert words is not None
    shown = shown_command([without_address_credentials(word) for word in words], limit=120)
    executable = mcp_proxy._resolve_executable(words[0])
    if executable is not None:
        unsafe = mcp_proxy._unsafe_for_batch_file(executable, words[1:])
        if unsafe:
            return Step(name, entry, None, (
                f"skipped: the proxy would refuse to pass {printable(unsafe[0], limit=60)!r} to the batch file "
                f"{printable(executable, limit=120)} (cmd.exe would change it). Start the program behind it "
                "directly, for example with node, then wrap again"
            ))
    label = server_label(name, taken)
    try:
        new = wrap_entry(entry, settings, label, pins_file(settings, client, label, str(config.path)))
    except WrapError as exc:
        return Step(name, entry, None, f"skipped: {exc}")
    problem = launcher_problem(proxy_command_of(new), project)
    if problem:
        return Step(name, entry, None, f"skipped: the program that would start the proxy, "
                                       f"{printable(settings.python, limit=120)}, {problem}")
    says = f"will be wrapped, as --name {label}: {shown}"
    if executable is None:
        says += (f"\n      (note: '{printable(words[0], limit=60)}' is not on this terminal's PATH; the proxy looks "
                 "for it on the PATH the client gives it, never in the current folder)")
    says += "".join(f"\n      {line}" for line in launch_warnings(words))
    return Step(name, entry, new, says)


def _bridge_step(config: ConfigFile, client: str, name: str, entry: Any, settings: ProxySettings,
                 taken: set[str], project: Path | None, allow_http: bool) -> Step:
    """A remote entry, with wrap --bridge: turned into a stdio entry that starts the bridge, which is then wrapped
    as any stdio entry is. Left alone, with the reason, when it is not read with certainty (bridge.bridged), and
    when unwrap would not give it back exactly."""
    try:
        stdio = bridge.bridged(entry, client, allow_http=allow_http)
    except WrapError as exc:
        return Step(name, entry, None, f"skipped: a remote server, not bridged: {exc}; it stays NOT protected")
    step = _wrap_step(config, client, name, stdio, settings, taken, project)
    if step.new is None:
        return Step(name, entry, None, step.says.replace("skipped: ", "skipped: a remote server, not bridged: ", 1))
    try:
        back = bridge.unbridged(unwrap_entry(step.new))
    except WrapError:
        back = None
    if back is None or list(back.items()) != list(entry.items()):
        return Step(name, entry, None, "skipped: a remote server, not bridged: unwrap could not give it back exactly")
    address = printable(without_address_credentials(entry.get("url", entry.get("serverUrl", ""))), limit=200)
    says = step.says.replace("will be wrapped,", f"will be bridged ({bridge.SPEC}) and wrapped,", 1)
    says = says.replace(": " + shown_command(command_line(stdio) or [], limit=120), f": {address}", 1)
    return Step(name, entry, step.new, says, done=BRIDGED)


def _wrapped_already_step(name: str, entry: Any, settings: ProxySettings) -> Step:
    """An entry that is wrapped already. It is left alone, except that one without a session group (as
    versions before 0.6 wrapped) is given this run's group: that one option is the whole change."""
    found = proxy_command_of(entry)
    group = found.value("--session-group")
    asks = _asks_otherwise(found, settings) + _lets_through_otherwise(found, settings)
    if settings.session_group is None:
        return Step(name, entry, None, "skipped: already wrapped" + asks)
    if group is not None:
        other = "" if group.lower() == settings.session_group.lower() else (
            f", in session group '{printable(group, limit=64)}' (not '{settings.session_group}': it does not "
            "share flow marks with the servers of that group)")
        return Step(name, entry, None, "skipped: already wrapped" + other + asks)
    try:
        new = add_session_group(entry, settings.session_group, settings.python)
    except WrapError as exc:
        return Step(name, entry, None, f"skipped: already wrapped, without a session group, so its flow marks "
                                       f"stay its own: {exc}")
    return Step(name, entry, new, f"already wrapped, without a session group (as versions before 0.6 wrapped): "
                                  f"--session-group {settings.session_group} will be added; nothing else of the "
                                  f"entry changes{asks}", done="given the session group")


def _asks_otherwise(found: ProxyCommand, settings: ProxySettings) -> str:
    """What to add about an entry that is wrapped already, when this run was given --approve-with and the
    entry asks in another way, or nobody. wrap leaves it as it is, so that is said, with what to do; empty
    when no --approve-with was given or the entry has the same."""
    wanted, has = list(settings.approve_with), found.values("--approve-with")
    if not wanted or has == wanted:
        return ""
    if not has:
        return ("; it has no --approve-with, so its 'ask' calls are refused: unwrap it, then wrap again with "
                "--approve-with")
    return (f"; it asks through {_ways_to_ask(has)}, not through {_ways_to_ask(wanted)}: to change that, unwrap "
            "it, then wrap again")


def _lets_through_otherwise(found: ProxyCommand, settings: ProxySettings) -> str:
    """What to add about an entry that is wrapped already, when this run was given --allow-method or
    --allow-extension and the entry has others, or none. wrap leaves it as it is, so that is said, with what
    to do; empty when the run names none or the entry has the same."""
    wanted = (list(settings.allow_methods), list(settings.allow_extensions))
    has = (found.values("--allow-method"), found.values("--allow-extension"))
    if not any(wanted) or has == wanted:
        return ""
    if not any(has):
        return ("; it has no --allow-method or --allow-extension, so it lets none of these through: unwrap it, "
                "then wrap again with them")
    return ("; it lets through other methods or extensions than this command names (--allow-method, "
            "--allow-extension): to change that, unwrap it, then wrap again")


def _ways_to_ask(values: list[str]) -> str:
    """--approve-with values as the proxy describes them, in order: "dialog, else command /opt/approve"."""
    described = ["command " + value[len(COMMAND_PREFIX):] if value.startswith(COMMAND_PREFIX) else value
                 for value in values]
    return ", else ".join(printable(text, limit=200) for text in described)


def _shares_the_group(plan: list[Step], settings: ProxySettings) -> bool:
    """Whether any entry is, or would be, in this run's session group."""
    if settings.session_group is None:
        return False
    for step in plan:
        found = proxy_command_of(step.new if step.new is not None else step.old)
        group = found.value("--session-group") if found is not None else None
        if group is not None and group.lower() == settings.session_group.lower():
            return True
    return False


def launch_warnings(words: list[str]) -> list[str]:
    """doctor's launch checks of a server command, as warnings: wrap protects a server, not how it starts."""
    return [("WARNING (doctor fails this): " if line.level == "fail" else "warning: ") + line.text
            for line in launch_lines(words)]


# ---- showing ---------------------------------------------------------------------------------------

def _print_header(config: ConfigFile, client: str, settings: ProxySettings, policy_path: str, policy: Policy,
                  shares: bool = True, approvers: Sequence[ApprovalBackend] = ()) -> None:
    print(f"{CLIENTS[client].label} configuration: {shown_path(config.path)}")
    warnings = policy.warnings()
    note = f"; {len(warnings)} warning(s): agent-sentinel validate {shown_path(policy_path)}" if warnings else ""
    print(f"Policy: {shown_path(policy_path)} (default {policy.default}, {len(policy.tools)} tool rule(s){note})")
    asks = _ask_rules(policy, settings, approvers)
    if asks:
        print(f"  Its {asks}")
    for warning in approver_warnings(approvers):
        print(warning)
    widened = extras_text(settings.allow_methods, settings.allow_extensions)
    if widened:
        print(f"Each wrapped server {widened}.")
    print(f"Each wrapped server logs to {shown_path(settings.audit)}")
    print(f"and keeps its tool pins in its own file in {shown_path(settings.pins_folder)}")
    if settings.session_group is not None and shares:  # only when an entry is, or would be, in the group
        print(f"The servers share their flow marks as session group '{settings.session_group}' "
              "(--no-session-group keeps each server's own)")
    exposed = clients.files_inside_project(
        config.path, {"policy": policy_path, "audit log": settings.audit, "pins folder": settings.pins_folder})
    if exposed:
        print(f"Warning: the {', the '.join(exposed)} would be inside the project folder, where the agent's own tools "
              "may be able to change them (and so switch the protection off). Keep them in the agent-sentinel home "
              "folder.")
    if settings.monitor:
        print("Monitor mode: the proxies will log what they would block, and block NOTHING.")
    if settings.contain:
        print("Contained: each server, and the processes it starts, end with its proxy (--contain; cleanup, "
              "not isolation).")
    if settings.withhold_new_entries:
        print("New entries: a tool, prompt or template that is new since a server's pins file was written is held "
              "back until pins accept takes it (--new-entries withhold).")


def _ask_rules(policy: Policy, settings: ProxySettings, approvers: Sequence[ApprovalBackend]) -> str:
    """What becomes of the policy's 'ask' rules with the entries this run writes or prints: who is asked, or that
    the proxy refuses them and how to give it someone to ask. Empty for a policy that never asks."""
    if not policy.may_ask():
        return ""
    if approvers:
        return (f"'ask' rules are asked about through {_ways_to_ask(list(settings.approve_with))} (--approve-with)"
                + (", once the proxies run without --monitor: monitor mode asks nobody." if settings.monitor else "."))
    return ("'ask' rules are refused by the proxy unless it is started with an approver (--approve-with): "
            "add --approve-with dialog to this command (or elicitation, or command:PROGRAM).")


def approver_warnings(approvers: Sequence[ApprovalBackend]) -> list[str]:
    """doctor's warning for each approver that cannot ask on this machine, as this terminal sees it.

    The client may start the proxy with another environment (a display this
    terminal does not have), so it is a warning and the entry is written:
    the proxy says the same when it starts, and then refuses what it would
    have asked about. Nothing is run and no window is opened to find out.
    """
    return [f"Warning: {line.text}." for line in asking_lines(approvers) if line.level == "warn"]


def print_plan(plan: list[Step]) -> None:
    print()
    width = min(30, max([len(printable(step.name, limit=30)) for step in plan] or [4]))
    for step in plan:
        print(f"  {printable(step.name, limit=30):{width}}  {step.says}")


def _print_extensions(config_path: Path) -> None:
    extensions = clients.desktop_extensions(config_path)
    if extensions:
        print(f"\n  Desktop Extensions ({len(extensions)}): not wrappable, so NOT protected. Claude Desktop starts "
              "them itself; to protect one, turn it off and add its server as an entry instead:")
        print("    " + ", ".join(printable(name, limit=60) for name in extensions))


def shown_entry(entry: Any) -> str:
    """An entry as JSON for a person to read: env and header values hidden, recognisable secrets redacted."""
    if isinstance(entry, dict):
        entry = {
            key: ({name: HIDDEN for name in value} if key in ("env", "headers") and isinstance(value, dict) else value)
            for key, value in entry.items()
        }
        for key in ("command", "args", "url", "serverUrl"):  # a password written into an address
            if isinstance(entry.get(key), str):
                entry[key] = without_address_credentials(entry[key])
            elif isinstance(entry.get(key), list):
                entry[key] = [without_address_credentials(word) if isinstance(word, str) else word
                              for word in entry[key]]
    return json.dumps(redact_value(entry), indent=2, ensure_ascii=False)


def print_diffs(plan: list[Step], done: str) -> None:
    """The change to each entry as a unified diff (env values never shown). The rest of the file is not touched."""
    print("\nThe change (only these entries change; the rest of the file is kept as it is):")
    for step in plan:
        if step.new is None:
            continue
        name = printable(step.name, limit=60)
        for line in difflib.unified_diff(shown_entry(step.old).splitlines(), shown_entry(step.new).splitlines(),
                                         fromfile=f"{name} (now)", tofile=f"{name} ({step.done or done})",
                                         lineterm="", n=2):
            print(printable(line, limit=1000))


def _warn_about_python(python: str, check: PythonCheck) -> None:
    """Say so if the Python the entries start cannot run this agent-sentinel the safe way, or at all."""
    shown = printable(python, limit=200)
    if check.version is None:
        print(f"\nWarning: {shown} cannot import agent_sentinel when started from another folder, so the wrapped "
              f"servers would not start. Install the package for that Python ({INSTALL_COMMAND}, run with that "
              "Python; see Install in the README) before you restart the client.")
        return
    if not check.isolated:
        print(f"\nWarning: {shown} finds agent_sentinel only in your own site-packages (pip install --user), which "
              "Python's isolated mode (-I) leaves out. So the entries start it without -I, and a folder named "
              "agent_sentinel in the folder the client starts a server in would run instead of the proxy. "
              "Install the package for all users or in a virtual environment, then wrap again.")
    if check.version != __version__:
        print(f"\nWarning: {shown} has agent-sentinel {printable(check.version, limit=20)} installed, not "
              f"{__version__} (this command); the wrapped entries need {__version__}'s proxy options.")


# ---- an entry to paste ---------------------------------------------------------------------------

def _print_snippet(args: argparse.Namespace) -> int:
    command = args.server_command
    if not command:
        raise CommandError("give the server command after '--'")
    for option, given in (("--config", args.config), ("--project", args.project), ("--apply", args.apply),
                          ("--server", args.server), ("--bridge", args.bridge),
                          ("--bridge-allow-http", args.bridge_allow_http)):
        if given:
            raise CommandError(f"{option} is for editing a configuration; with a server command after '--', wrap "
                               "only prints an entry to paste")
    if not args.name:
        raise CommandError("give the server a name with --name, for example --name files")
    approvers = _approvers(args.approve_with)
    _check_extras(args)
    loaded = _policy(args.policy)
    if loaded is None:
        return EXIT_ERROR
    python = this_python()
    settings = _settings(args, loaded[0], python)
    label = server_label(args.name, set())
    entry: dict[str, Any] = {"command": command[0], "args": command[1:]}
    if args.client == "vscode":
        entry = {"type": "stdio", **entry}
    elif args.client == "copilot":  # as GitHub's example of the user's file writes a server
        entry = {"type": "local", **entry, "tools": ["*"]}
    # Named after the server command too, so that two entries printed for two servers given the same name
    # never share a pins file.
    pins = pins_file(settings, args.client, label, "\0".join(command))
    try:
        wrapped = wrap_entry(entry, settings, label, pins)
    except WrapError as exc:
        raise CommandError(f"cannot print an entry for this command: {exc}") from exc
    info = CLIENTS[args.client]
    print(f"{info.label}: the server '{printable(args.name, limit=60)}' with the proxy in front of it."
          + (f" {info.note}" if info.note else ""))
    for line in clients.snippet(args.client, args.name, wrapped).splitlines():
        print(printable(line, limit=5000))
    print("If the server needs environment variables, keep them in the entry's env as before.")
    asks = _ask_rules(loaded[1], settings, approvers)
    if asks:  # as for a configuration that is wrapped: an entry without an approver refuses every "ask"
        print(f"The policy's {asks}")
    widened = extras_text(settings.allow_methods, settings.allow_extensions)
    if widened:
        print(f"The entry {widened}.")
    for warning in launch_warnings(command):
        print(warning[0].upper() + warning[1:])
    for warning in approver_warnings(approvers):
        print(warning)
    for folder in make_folders(settings):
        print(f"Created the folder {shown_path(folder)}")
    _warn_about_python(settings.python, python)
    print(f"Then: {info.restart}")
    return EXIT_OK
