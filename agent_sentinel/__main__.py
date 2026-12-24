"""Command line for agent-sentinel.

    agent-sentinel proxy --policy policy.json -- <mcp server command...>
    agent-sentinel init --template starter              write a first policy (or: init -- <server command>)
    agent-sentinel inspect -- <server command>          list a server's tools and what the proxy would do
    agent-sentinel clients                              list the MCP client configurations on this machine
    agent-sentinel wrap --client NAME --policy POLICY   put the proxy in front of a client's servers
    agent-sentinel unwrap --client NAME                 take it out again
    agent-sentinel doctor                               check that every server is protected
    agent-sentinel hook install claude-code --policy P  enforce the policy inside Claude Code (its hooks)
    agent-sentinel allow-once CODE                      allow once a call a hook refused for want of a prompt
    agent-sentinel release [CODE]                       read a result the proxy withheld and kept, and release it
    agent-sentinel pins diff --pins FILE                see what changed in a definition the proxy removed
    agent-sentinel check POLICY TOOL [name=value ...]   try one call against a policy
    agent-sentinel test POLICY CASES.json               run a policy's test cases (for CI)
    agent-sentinel validate POLICY                      check that a policy file is well formed
    agent-sentinel schema policy                        print the policy file's JSON Schema, for an editor
    agent-sentinel scan [FILE ...]                      scan text (or stdin) for prompt injection
    agent-sentinel scan-repo [FOLDER]                   check a repository's agent files (a hygiene check)
    agent-sentinel trust [FOLDER]                       show what a folder would run by itself
    agent-sentinel capabilities [FOLDER]                show what an agent can reach there, and what is risky together
    agent-sentinel report AUDIT_LOG                     summarize an audit log
    agent-sentinel explain AUDIT_LOG [--ref REF]        say why calls were blocked, and how to allow them
    agent-sentinel suggest AUDIT_LOG --policy POLICY    draft rules from a monitor-mode log
    agent-sentinel replay AUDIT_LOG --policy NEW        which logged calls a changed policy decides otherwise
    agent-sentinel audit verify AUDIT_LOG               check the audit log's hash chain (and MACs)
    agent-sentinel demo                                 see the firewall and the proxy at work

This module only builds the argument parser and hands each command to the
module that does its work, agent_sentinel/cli_<command>.py (see cli_common.py
for what such a module provides). The proxy parses its own arguments, in
mcp_proxy.py. A command module that sets TAKES_SERVER_COMMAND gets what
follows the first "--" as `args.server_command`, word for word.

Everything printed may contain untrusted text (file contents, tool names
from an audit log), so the command modules pass it through `printable` first.
"""

from __future__ import annotations

import argparse
import importlib
import sys
from typing import Any

from . import __version__, shortened_options, stderr_lines

# The commands, in the order --help lists them: each is run by the module agent_sentinel/cli_<name>.py.
_COMMAND_NAMES = (
    "init", "inspect", "clients", "wrap", "unwrap", "doctor", "hook", "allow-once", "release", "stop", "resume", "pins", "check", "test", "validate",
    "schema", "scan", "scan-repo", "trust", "capabilities", "report", "explain", "suggest", "replay", "audit", "demo",
    "advisories",
)


def _commands() -> tuple[tuple[str, Any], ...]:
    """Each command's name and the module that runs it.

    The modules are loaded here, not when this one is: Claude Code starts
    `hook claude-code` anew for every event, and that command needs none of
    the others (see main).
    """
    return tuple((name, importlib.import_module(f".cli_{name.replace('-', '_')}", __package__))
                 for name in _COMMAND_NAMES)


def __getattr__(name: str) -> Any:
    """_COMMANDS, the commands with their modules as 0.5 had them, for code that lists them (tests do)."""
    if name == "_COMMANDS":
        return _commands()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# Exit code for a command stopped with Ctrl+C, as shells report it.
_EXIT_INTERRUPTED = 130


def _make_output_safe() -> None:
    """Never crash on a character the console cannot show (common on Windows), nor on a stderr that is not there."""
    stderr_lines.replace_missing()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")


def _keep_the_exit_code() -> None:
    """Stop using an output stream that can no longer be written, before the process ends.

    Python flushes stdout and stderr once more when it exits, and when one
    of them cannot be flushed (a pipe whose reader has gone) it exits with
    code 120, whatever code the command chose. The Claude Code hook answers
    with its exit code: a block (2) would become an error that Claude Code
    before v2.1.295 does not block on, and an allowed call (0) a failure. A
    stream whose flush fails is replaced by one that keeps nothing, so the
    exit code stays the command's.
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        try:
            if stream is not None:
                stream.flush()
        except (OSError, ValueError):
            setattr(sys, name, stderr_lines.Nowhere())


def _top_parser() -> argparse.ArgumentParser:
    """The parser before any command is added to it: all that `agent-sentinel --version` needs."""
    parser = argparse.ArgumentParser(prog="agent-sentinel", description="A firewall for AI agent tool calls.")
    parser.epilog = "Run agent-sentinel --help-json for a machine-readable catalog of commands and options."
    parser.add_argument("--version", action="version", version=f"agent-sentinel {__version__}")
    return parser


def _build_parser() -> tuple[argparse.ArgumentParser, dict[str, argparse.ArgumentParser]]:
    """The parser, and the parser of each command (for error messages that show the command's usage)."""
    parser = _top_parser()
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    commands.add_parser("proxy", help="run an MCP server behind the firewall (see: proxy --help)")
    command_parsers = {}
    for name, module in _commands():
        command = commands.add_parser(
            name,
            help=module.HELP,
            usage=getattr(module, "USAGE", None),
            description=getattr(module, "DESCRIPTION", None) or module.HELP,
            epilog=getattr(module, "EPILOG", None),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        module.add_arguments(command)
        shortened_options.keep(name, command)  # the shortened options 0.5.0 took still mean what they meant
        command.set_defaults(func=module.run, module=module)
        command_parsers[name] = command
    return parser, command_parsers


def _describe_parser(parser: argparse.ArgumentParser) -> dict[str, Any]:
    """Read public arguments from the same parsers that handle commands. Omit runtime defaults."""
    options = {}
    positionals = []
    subcommands = {}
    for action in parser._actions:
        if action.help == argparse.SUPPRESS:
            continue
        if isinstance(action, argparse._SubParsersAction):
            subcommands = {name: _describe_parser(child) for name, child in action.choices.items()}
            continue
        details = {
            "help": action.help or "",
            "required": action.required,
            "nargs": 1 if action.nargs is None else action.nargs,
            "repeatable": isinstance(action, argparse._AppendAction),
            "choices": list(action.choices) if action.choices is not None else None,
        }
        if action.option_strings:
            for flag in action.option_strings:
                options[flag] = details
        else:
            positionals.append({"name": action.dest, **details})
    return {"description": parser.description or "", "options": options, "positionals": positionals,
            "subcommands": subcommands}


def _print_catalog() -> None:
    from . import mcp_proxy
    from .cli_common import json_document

    _, parsers = _build_parser()
    parsers["proxy"] = mcp_proxy._argument_parser()
    print(json_document({"version": __version__,
                         "commands": {name: _describe_parser(parser) for name, parser in parsers.items()}}))


def _split_server_command(argv: list[str]) -> tuple[list[str], list[str] | None]:
    """Split "COMMAND [options] -- server words..." at the first "--", for the commands that start a server.

    argparse treats "--" differently from one Python version to the next, and
    the server's own words (its options, a second "--") must reach it exactly
    as written. None when there is no "--" or the command takes no server command.
    """
    takes = {name for name, module in _commands() if getattr(module, "TAKES_SERVER_COMMAND", False)}
    if argv[:1] and argv[0] in takes and "--" in argv:
        at = argv.index("--")
        return argv[:at], argv[at + 1:]
    return argv, None


def main(argv: list[str] | None = None) -> int:
    _make_output_safe()
    try:
        return _run(sys.argv[1:] if argv is None else argv)
    finally:
        _keep_the_exit_code()


def _run(argv: list[str]) -> int:
    if argv == ["--help-json"]:
        _print_catalog()
        return 0
    if argv[:2] == ["hook", "claude-code"]:
        # What Claude Code runs for every event: answered without loading the other commands.
        from . import cli_hook

        return cli_hook.run_event(argv[2:])
    if argv[:1] == ["hook"] and len(argv) > 1:
        # What another host runs for every event (hosts.py): answered the same way, by that host's adapter.
        from . import cli_hook

        if argv[1] in cli_hook.OTHER_HOSTS:
            return cli_hook.run_host_event(argv[1], argv[2:])
    if argv[:1] == ["proxy"]:  # the proxy parses its own arguments, including the '--' part
        from . import mcp_proxy

        mcp_proxy.exit_process(mcp_proxy.main(argv[1:]))  # does not return: see exit_process for why

    if argv == ["--version"]:
        # Answered by the same parser action as ever, without loading every command to build the rest.
        parser, command_parsers, server_command = _top_parser(), {}, None
    else:
        parser, command_parsers = _build_parser()
        argv, server_command = _split_server_command(argv)
    try:
        # parse_known_args, so that `check` can take name=value arguments after its options as
        # well as before them (argparse alone would refuse "check p.json tool --proxy a=1").
        args, extras = parser.parse_known_args(argv)
        if not hasattr(args, "func"):  # "proxy" reached here because something came before it, such as "--"
            parser.error("write 'proxy' first: agent-sentinel proxy --policy FILE -- COMMAND")
        if getattr(args.module, "TAKES_SERVER_COMMAND", False):
            args.server_command = server_command
        take_extras = getattr(args.module, "take_extra_arguments", None)
        if extras and (take_extras is None or not take_extras(args, extras)):
            from .textutil import printable

            command_parsers[args.command].error(f"unrecognized arguments: {printable(' '.join(extras), limit=200)}")
        return args.func(args)
    except KeyboardInterrupt:
        return _EXIT_INTERRUPTED
    except Exception as exc:
        code = _exit_code_of(exc)
        if code is None:
            raise
        return code


def _exit_code_of(exc: Exception) -> int | None:
    """Say what stopped a command and give its exit code; None for an error that is not one a command reports.

    What the commands share is loaded here and not with this module: `--version` and the hook's events
    do not need it.
    """
    from .cli_common import EXIT_ERROR, CommandError, print_error

    if isinstance(exc, CommandError):
        print_error(str(exc))
        return EXIT_ERROR
    if isinstance(exc, OSError):
        # argparse's own as well: on Python 3.10 it fails over a stderr that cannot be written, where
        # it means to refuse the command line with this same exit code.
        print_error(f"{exc.strerror or type(exc).__name__}: {exc.filename}" if exc.filename else str(exc))
        return EXIT_ERROR
    return None


if __name__ == "__main__":
    sys.exit(main())
