"""`agent-sentinel capabilities`: what an agent working in a folder can reach, and what is risky together.

    agent-sentinel capabilities
    agent-sentinel capabilities ../cloned-repository --format json

`scan-repo` reports each finding by itself. Some matter little alone and much
together: an instruction file anyone with a commit can change is ordinary,
and so is a setting that lets the agent run shell commands without asking;
the two in one folder mean that committed text can run commands. This
command names what the folder's files give an agent (CAPABILITIES), then the
combinations of them that make a path from text somebody else writes to an
action nobody is asked about (CHAINS), each with the files and lines it was
read from.

It is a view of `scan-repo`'s findings (repo_scan.scan_repository) and of
the kinds of files it read, with no checks of its own and no accept file. It
reads the folder's files only: what the user's own settings, a managed
policy or the command line add is not in it, so a folder that shows nothing
here can still be opened by an agent that asks nobody.

Exit codes: 0 when no chain was found, 1 when one was (with --fail-on: one
at or above the level), 2 when a file could not be checked or the folder is
not one.
"""

from __future__ import annotations

import argparse
import os
from dataclasses import dataclass

from . import repo_scan
from .cli_common import EXIT_ERROR, EXIT_FAIL, EXIT_OK, CommandError, full_path, json_document
from .detector import SEVERITY_ORDER
from .textutil import printable

NOTE = ("A view of scan-repo's findings in the folder's own files, with pattern rules: the user's settings, a "
        "managed policy and the command line are not read, and no chain found does not say that the folder is safe.")
HELP = "show what an agent working in a folder can reach, and which of it is risky together"
DESCRIPTION = (
    "Name what the files of a folder give a coding agent (instructions it reads, commands it may run without "
    "asking, servers and hooks that start, where it can send data), then the combinations that make a path from "
    "text somebody else writes to an action nobody is asked about. Nothing the folder names is run. " + NOTE
)
EPILOG = """\
exit codes:
  0  no chain found (with --fail-on: none at or above the level)
  1  a chain found (with --fail-on: one at or above the level)
  2  a file or folder could not be checked, or FOLDER is not a folder

examples:
  agent-sentinel capabilities
  agent-sentinel capabilities ../cloned-repository --fail-on high
  agent-sentinel capabilities --format json
"""


@dataclass(frozen=True)
class Capability:
    """One thing the folder gives an agent: the rules of scan-repo, or the kinds of files, that show it."""

    key: str
    title: str
    rules: tuple[str, ...] = ()
    kinds: tuple[str, ...] = ()


CAPABILITIES: tuple[Capability, ...] = (
    Capability("instructions", "Text of the folder is read by the agent as instructions",
               kinds=("instructions", "skill")),
    Capability("outside-text", "Text from people without write access reaches the agent",
               rules=("workflow.outside-trigger", "workflow.untrusted-text", "workflow.untrusted-checkout")),
    Capability("unattended", "The agent acts without asking",
               rules=("setting.permission-mode", "setting.auto-approve", "agent.permission-mode", "toml.setting",
                      "mcp.skips-confirmation", "hook.grants-permission", "setting.sandbox",
                      "workflow.risky-input", "script.starts-agent")),
    Capability("shell", "The agent may run shell commands or code without asking",
               rules=("setting.allows-shell", "setting.allows-repository-programs", "skill.allowed-tools",
                      "skill.load-command", "setting.allows-command")),
    Capability("starts-programs", "Programs of the folder start with the agent",
               rules=("hook.runs-program", "hook.other-handler", "setting.runs-program",
                      "setting.enables-mcp-servers", "mcp.runs-program", "mcp.risky-launch", "plugin.runs-program",
                      "plugin.server", "copilot.extension")),
    Capability("network", "A command the folder runs talks to another machine",
               rules=("command.network", "command.encoded_host", "codeblock.encoded_host")),
    Capability("remote", "Work or data is handed to another host",
               rules=("mcp.remote-server", "agent.remote", "setting.redirecting-env", "plugin.bundle-url",
                      "env.redirects-agent")),
    Capability("reads-credentials", "A command the folder runs reads credentials",
               rules=("command.secret_read", "script.reads-credentials")),
    Capability("holds-secret", "A credential is written in a file of the folder",
               rules=("setting.secret-in-file", "mcp.secret-in-file", "npm.secret-in-file",
                      "workflow.secret-in-file")),
    Capability("protection-off", "A protection is switched off or can be passed",
               rules=("setting.disables-hooks", "mcp.sandbox-off", "hook.fails-open", "command.security_downgrade",
                      "command.config_write")),
    Capability("fetches-code", "Code is fetched and run from outside the folder",
               rules=("command.install", "codeblock.download-run", "mcp.unpinned-package", "mcp.typosquat",
                      "mcp.malicious-package", "mcp.other-registry", "marketplace.unpinned",
                      "marketplace.plain-http", "server.plain-http", "server.unhashed-bundle")),
)


@dataclass(frozen=True)
class Chain:
    """Capabilities that are risky together: every one of `needs` must be there. With `same_file`, all of
    them must be shown by one file: two commands in different files may have nothing to do with each other."""

    key: str
    level: str
    title: str
    needs: tuple[str, ...]
    impact: str
    same_file: bool = False


CHAINS: tuple[Chain, ...] = (
    Chain("instructions-to-shell", "high",
          "Instructions of the folder reach a shell nobody is asked about",
          ("instructions", "shell"),
          "Text committed to this folder can have the agent run commands on this machine without a question."),
    Chain("outside-text-to-action", "high",
          "People without write access can steer an agent that acts by itself",
          ("outside-text", "unattended"),
          "An issue, a comment or a pull request can direct an agent that asks nobody before it acts."),
    Chain("outside-text-to-shell", "high",
          "People without write access reach a shell nobody is asked about",
          ("outside-text", "shell"),
          "An issue, a comment or a pull request can have the agent run commands without a question."),
    Chain("secrets-out", "medium",
          "Commands of one file read credentials or an agent's configuration, and talk to another machine",
          ("reads-credentials", "network"),
          "One file runs a command that reads a credential file or an agent's configuration and a command that "
          "talks to another machine. If they work together, what is read can leave; they may be unrelated.",
          same_file=True),
    Chain("instructions-unattended", "medium",
          "Instructions of the folder steer an agent that acts without asking",
          ("instructions", "unattended"),
          "Text committed to this folder is followed by an agent whose actions nobody confirms."),
    Chain("unattended-unprotected", "medium",
          "The agent acts without asking while a protection is off",
          ("unattended", "protection-off"),
          "Nobody is asked, and a hook, a sandbox or a certificate check that could have refused is off."),
    Chain("starts-fetched-code", "medium",
          "Code fetched from outside starts with the agent",
          ("starts-programs", "fetches-code"),
          "Opening the folder with an agent runs code that is fetched when it starts, which can change after "
          "you read it."),
)
CHAIN_LEVEL = "medium"  # the least level of a finding that a chain is made of
MAX_EVIDENCE = 5  # places named for one capability; its count is of all of them


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("folder", nargs="?", default=".", metavar="FOLDER",
                        help="the folder to look at (default: the current folder)")
    parser.add_argument("--fail-on", choices=("medium", "high"), metavar="LEVEL",
                        help="exit with 1 only for a chain of this level or higher (medium, high)")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="output format (default text)")


def evidence_of(scan: repo_scan.RepoScan, least: str = "low") -> dict[str, list[tuple[str, int | None, str]]]:
    """For each capability the folder shows: where it was read, as (file, line, what was read there).

    `least`: the level a finding must have to show one. The list of capabilities takes every finding; a
    chain is made of findings at medium or above only (CHAIN_LEVEL), so that a setting the scan itself rates
    low, such as one the host does not honour from a project's file, makes no chain."""
    found: dict[str, list[tuple[str, int | None, str]]] = {}
    for capability in CAPABILITIES:
        places = [(finding.file, finding.line, f"{finding.message} ({finding.rule})")
                  for finding in sorted(scan.findings, key=lambda f: (-SEVERITY_ORDER[f.level], f.file, f.line or 0))
                  if finding.rule in capability.rules and SEVERITY_ORDER[finding.level] >= SEVERITY_ORDER[least]]
        places += [(file, None, f"read as {repo_scan.KIND_TEXT[kind]}")
                   for file, kind, _ in scan.files if kind in capability.kinds]
        if places:
            found[capability.key] = places
    return found


def _shared_file(chain: Chain, evidence: dict[str, list]) -> str | None:
    """The first file that shows every capability of a chain, or None."""
    files = [{file for file, _, _ in evidence[need]} for need in chain.needs]
    shared = set.intersection(*files)
    return next((file for file, _, _ in evidence[chain.needs[0]] if file in shared), None)


def chains_of(evidence: dict[str, list]) -> list[Chain]:
    """The chains whose every capability the folder shows, the worst first, in the order of CHAINS."""
    present = [chain for chain in CHAINS if all(need in evidence for need in chain.needs)
               and (not chain.same_file or _shared_file(chain, evidence) is not None)]
    return sorted(present, key=lambda chain: -SEVERITY_ORDER[chain.level])


def place_of(chain: Chain, need: str, evidence: dict[str, list]) -> tuple[str, int | None]:
    """Where a chain's capability is shown: its first place, or its first in the file the chain is about."""
    shared = _shared_file(chain, evidence) if chain.same_file else None
    file, line, _ = next(place for place in evidence[need] if shared is None or place[0] == shared)
    return file, line


def run(args: argparse.Namespace) -> int:
    folder = full_path(args.folder)
    if not args.folder.strip() or not os.path.isdir(folder):
        raise CommandError(f"{args.folder} is not a folder")
    scan = repo_scan.scan_repository(folder)  # no accept file: the folder does not say what it may reach
    evidence = evidence_of(scan)
    strong = evidence_of(scan, CHAIN_LEVEL)
    chains = chains_of(strong)
    counted = [chain for chain in chains
               if args.fail_on is None or SEVERITY_ORDER[chain.level] >= SEVERITY_ORDER[args.fail_on]]
    code = EXIT_ERROR if scan.not_read_count else EXIT_FAIL if counted else EXIT_OK
    verdict = {EXIT_ERROR: "error", EXIT_FAIL: "chains-found", EXIT_OK: "no-chain"}[code]
    titles = {capability.key: capability.title for capability in CAPABILITIES}
    if args.format == "json":
        print(json_document({
            "verdict": verdict,
            "threshold": args.fail_on,
            "folder": printable(args.folder, limit=500),
            "capabilities": [
                {"capability": key, "title": titles[key], "count": len(places),
                 "evidence": [{"file": file, "line": line, "said": said} for file, line, said in places[:MAX_EVIDENCE]]}
                for key, places in evidence.items()
            ],
            "chains": [{"chain": chain.key, "level": chain.level, "title": chain.title, "needs": list(chain.needs),
                        "impact": chain.impact, "counted": chain in counted,
                        "places": [dict(zip(("capability", "file", "line"), (need, *place_of(chain, need, strong))))
                                   for need in chain.needs]} for chain in chains],
            "files": len(scan.files),
            "not_checked": [{"file": skipped.file, "why": skipped.why} for skipped in scan.not_read],
            "not_checked_count": scan.not_read_count,
            "note": NOTE,
        }))
        return code
    if evidence:
        print("What the folder's files give an agent:")
        for key, places in evidence.items():
            print(f"  {titles[key]} ({len(places)})")
            for file, line, said in places[:MAX_EVIDENCE]:
                print(f"    {file}{f':{line}' if line is not None else ''}  {said}")
            if len(places) > MAX_EVIDENCE:
                print(f"    ... and {len(places) - MAX_EVIDENCE} more")
    for chain in chains:
        print(f"[{chain.level.upper()}] {chain.title}")
        for number, need in enumerate(chain.needs, 1):
            file, line = place_of(chain, need, strong)
            print(f"  {number}. {titles[need]}: {file}{f':{line}' if line is not None else ''}")
        print(f"  Impact: {chain.impact}")
    if scan.not_read:
        print("Not checked:")
        for skipped in scan.not_read:
            print(f"  {skipped.file}: {skipped.why}")
        if scan.not_read_count > len(scan.not_read):
            print(f"  ... and {scan.not_read_count - len(scan.not_read)} more")
    print(f"Looked at {len(scan.files)} agent file(s) in {printable(args.folder, limit=300)}: {len(evidence)} of "
          f"{len(CAPABILITIES)} capabilities shown, {len(chains)} chain(s), {scan.not_read_count} file(s) not checked.")
    threshold = f"--fail-on {args.fail_on}" if args.fail_on else "any chain fails; --fail-on LEVEL sets a level"
    if code == EXIT_ERROR:
        print(f"Result: ERROR: {scan.not_read_count} file(s) or folder(s) could not be checked, so this says "
              "nothing about them")
    elif code == EXIT_FAIL:
        print(f"Result: FAILED ({threshold}; {len(counted)} chain(s) counted)")
    else:
        print(f"Result: passed ({threshold}; nothing counted)")
    print(NOTE)
    return code
