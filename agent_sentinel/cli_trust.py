"""`agent-sentinel trust`: what a folder would run by itself, before you open it.

    agent-sentinel trust ~/Downloads/take-home
    agent-sentinel trust --format json

A folder somebody else wrote can hold files that make a program run without
anybody asking: a task of the editor, a dev container's host command, a hook
of a coding agent, an MCP server the settings start, a git configuration, a
file named like a tool. `scan-repo` reports them among everything else it
finds. This command shows only those, sorted by the moment they run, so that
the question "may I open this?" has one short answer.

It is a view of `scan-repo`'s findings (repo_scan.scan_repository), with no
checks of its own and no accept file: a folder is not asked whether it may be
trusted. Nothing the folder names is run, and no link is followed out of it.

Exit codes: 0 when nothing was found that runs by itself, 1 when something
was, 2 when a file could not be checked or the folder is not one. A 0 is not
"safe": instructions that ask an agent to do harm run nothing by themselves,
and are `scan-repo`'s to report.
"""

from __future__ import annotations

import argparse
import os

from . import repo_scan
from .cli_common import EXIT_ERROR, EXIT_FAIL, EXIT_OK, CommandError, full_path, json_document
from .detector import SEVERITY_ORDER
from .textutil import printable

NOTE = ("A view of scan-repo's findings with pattern rules, not malware detection: nothing listed does not say "
        "that the folder is safe to open.")
HELP = "show what a folder would run by itself, before you open it with an editor or an agent"
DESCRIPTION = (
    "List the files of a folder that make a program run without anybody asking, sorted by the moment it runs: "
    "when an editor opens the folder, when a coding agent starts in it, when an MCP server it names is started, "
    "when a shell, git or a package manager runs there. It knows the files scan-repo reads: a package.json "
    "script, a Makefile or a pre-commit configuration is not among them. Nothing the folder names is run. " + NOTE
)
EPILOG = """\
exit codes:
  0  nothing found that runs by itself
  1  something runs by itself: read each line before you open the folder
  2  a file or folder could not be checked, or FOLDER is not a folder

examples:
  agent-sentinel trust ../cloned-repository
  agent-sentinel trust --format json
"""

# The moments, in the order they are shown, each with the rules of scan-repo that belong to it. A rule is in one
# moment only: the earliest at which what it reports can run.
MOMENTS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("open", "When an editor opens the folder", (
        "setting.task-on-open", "devcontainer.host-command", "devcontainer.runs-program",
        "setting.executable-path", "mcp.command-input", "setting.auto-approve",
    )),
    ("agent", "When a coding agent starts or acts in the folder", (
        "hook.runs-program", "hook.other-handler", "hook.toml-not-read", "hook.grants-permission",
        "setting.runs-program", "setting.enables-mcp-servers", "setting.plugins", "setting.redirecting-env",
        "toml.setting", "plugin.runs-program", "plugin.server", "plugin.bundle-url", "marketplace.runs-program",
        "skill.load-command", "copilot.extension", "agent.auth-command",
    )),
    ("server", "When an MCP server the folder names is started (a client may ask first)", (
        "mcp.runs-program", "mcp.risky-launch", "mcp.malicious-package", "mcp.vulnerable-package",
        "mcp.typosquat", "mcp.unpinned-package", "mcp.other-registry", "mcp.sandbox-off",
        "mcp.code-loading-env",
    )),
    ("tool", "When a shell, git, a package manager or another tool runs in the folder", (
        "direnv.runs-program", "git.runs-program", "git.hook-script", "git.includes-config",
        "git.attributes-elsewhere", "npm.runs-program", "package.setting", "file.planted-tool",
        "file.planted-module",
    )),
)
# Every other rule of scan-repo, written out: what it reports starts no program by itself. It tells an agent
# something (text, a permission), describes a command some other rule has already placed at its moment, or
# is about a workflow that runs on a hosting service, not on the machine of whoever opens the folder. A test
# holds the two lists to repo_scan.RULES, so that a new rule is put in one of them on purpose.
RUNS_NOTHING: tuple[str, ...] = (
    "text.*", "setting.proto-key", "hook.script-injection", "hook.fails-open", "file.not-read",
    "file.executable", "file.compiled", "file.link-outside", "file.chat-log",
    "workflow.outside-trigger", "workflow.untrusted-text", "workflow.untrusted-checkout", "workflow.risky-input",
    "workflow.checkout-token", "workflow.secret-in-file", "workflow.unpinned-action",
    "setting.disables-hooks", "setting.permission-mode", "setting.allows-shell",
    "setting.allows-repository-programs", "setting.secret-in-file", "setting.sandbox",
    "command.network", "command.install", "command.secret_read", "command.config_write", "command.obfuscation",
    "command.encoded_host", "command.destructive", "command.persistence", "command.security_downgrade",
    "command.unreadable", "codeblock.obfuscation", "codeblock.encoded_host", "codeblock.download-run",
    "mcp.skips-confirmation", "mcp.remote-server", "mcp.secret-in-file", "mcp.unusable-entry",
    "npm.secret-in-file", "npm.other-registry", "skill.allowed-tools", "agent.permission-mode", "agent.remote",
    "plugin.path-escape", "marketplace.unpinned", "marketplace.plain-http", "server.plain-http",
    "server.unhashed-bundle",
)
MOMENT_OF = {rule: key for key, _, rules in MOMENTS for rule in rules}
MAX_SHOWN = 200  # findings printed for one moment in the text output; JSON holds all of them


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("folder", nargs="?", default=".", metavar="FOLDER",
                        help="the folder to look at (default: the current folder)")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="output format (default text)")


def runs_by_itself(scan: repo_scan.RepoScan) -> dict[str, list[repo_scan.Finding]]:
    """The findings that mean a program runs unasked, by moment, each moment's worst first."""
    found: dict[str, list[repo_scan.Finding]] = {key: [] for key, _, _ in MOMENTS}
    for finding in scan.findings:
        moment = MOMENT_OF.get(finding.rule)
        if moment is not None:
            found[moment].append(finding)
    for findings in found.values():
        findings.sort(key=lambda finding: (-SEVERITY_ORDER[finding.level], finding.file, finding.line or 0))
    return found


def run(args: argparse.Namespace) -> int:
    folder = full_path(args.folder)
    if not args.folder.strip() or not os.path.isdir(folder):
        raise CommandError(f"{args.folder} is not a folder")
    scan = repo_scan.scan_repository(folder)  # no accept file: the folder does not say what it may run
    found = runs_by_itself(scan)
    total = sum(len(findings) for findings in found.values())
    code = EXIT_ERROR if scan.not_read_count else EXIT_FAIL if total else EXIT_OK
    verdict = {EXIT_ERROR: "error", EXIT_FAIL: "runs-by-itself", EXIT_OK: "nothing-found"}[code]
    if args.format == "json":
        print(json_document({
            "verdict": verdict,
            "folder": printable(args.folder, limit=500),
            "moments": [
                {"moment": key, "title": title, "count": len(found[key]),
                 "findings": [{"rule": finding.rule, "level": finding.level, "message": finding.message,
                               "file": finding.file, "line": finding.line} for finding in found[key]]}
                for key, title, _ in MOMENTS
            ],
            "count": total,
            "other_findings": len(scan.findings) - total,
            "files": len(scan.files),
            "not_checked": [{"file": skipped.file, "why": skipped.why} for skipped in scan.not_read],
            "not_checked_count": scan.not_read_count,
            "note": NOTE,
        }))
        return code
    for key, title, _ in MOMENTS:
        if not found[key]:
            continue
        print(f"{title} ({len(found[key])}):")
        for finding in found[key][:MAX_SHOWN]:
            line = f" line {finding.line}" if finding.line is not None else ""
            print(f"  [{finding.level.upper()}] {finding.file}{line}: {finding.message} ({finding.rule})")
        if len(found[key]) > MAX_SHOWN:
            print(f"  ... and {len(found[key]) - MAX_SHOWN} more")
    if scan.not_read:
        print("Not checked:")
        for skipped in scan.not_read:
            print(f"  {skipped.file}: {skipped.why}")
        if scan.not_read_count > len(scan.not_read):
            print(f"  ... and {scan.not_read_count - len(scan.not_read)} more")
    others = len(scan.findings) - total
    print(f"Looked at {len(scan.files)} agent file(s) in {printable(args.folder, limit=300)}: {total} finding(s) "
          f"of something that runs by itself, {others} other finding(s), {scan.not_read_count} file(s) not checked.")
    if code == EXIT_ERROR:
        print(f"Result: ERROR: {scan.not_read_count} file(s) or folder(s) could not be checked, so this says "
              "nothing about them")
    elif code == EXIT_FAIL:
        print("Result: this folder runs something by itself. Read each line above before you work in it")
    else:
        print("Result: nothing found that runs by itself")
    if others:
        print("Next: agent-sentinel scan-repo shows the other findings (what the folder's files tell an agent)")
    print(NOTE)
    return code
