"""`agent-sentinel trust`: what a folder would run by itself, before you open it.

    agent-sentinel trust ~/Downloads/take-home
    agent-sentinel trust --format json

A folder somebody else wrote can hold files that make a program run without
anybody asking: a task of the editor, a dev container's host command, a hook
of a coding agent, an MCP server the settings start, a git configuration, a
file named like a tool. `scan-repo` reports them among everything else it
finds. This command shows only those, sorted by the moment they run, so that
the question "may I open this?" has one short answer.

It is a view of `scan-repo --build-files`' findings (repo_scan.scan_repository
with build_files=True), with no checks of its own and no accept file: a folder
is not asked whether it may be trusted. The build files are what the project
runs as a side effect of an everyday command (project_runs.py): the scripts a
package manager runs at install, a setup.py, a build backend or hook of the
folder that pip runs, build files that are programs (build.rs, settings.gradle,
a Gemfile), tool settings that name a program (.cargo/config.toml, a wrapper),
a Makefile's commands that run while make reads it, git hooks kept in the
folder, and a submodule whose address runs a program. Nothing the folder names
is run, and no link is followed out of it.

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

NOTE = ("A view of scan-repo's findings and of the folder's build files, with pattern rules, not malware "
        "detection: nothing listed does not say that the folder is safe to open.")
HELP = "show what a folder would run by itself, before you open it with an editor or an agent"
DESCRIPTION = (
    "List the files of a folder that make a program run without anybody asking, sorted by the moment it runs: "
    "when an editor opens the folder, when a coding agent starts in it, when an MCP server it names is started, "
    "when a shell, git or a package manager runs there, and when its packages are installed or built, make "
    "reads its Makefile or git runs hooks it keeps (the install scripts of package.json, composer.json and pdm, "
    "setup.py, a build backend of the folder, build.rs, settings.gradle, .cargo/config.toml, a Gradle or Maven "
    "wrapper, $(shell ...) in a Makefile, husky, pre-commit, lefthook, risky submodules). The shell scripts "
    "those name are read as commands, and scripts in JavaScript and Python are matched for a few patterns; what "
    "a person asks for by name (npm test, make) is not listed. Nothing the folder names is run. " + NOTE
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
        "setting.executable-path", "mcp.command-input", "setting.auto-approve", "idea.startup-task",
        "idea.file-watcher",
    )),
    ("agent", "When a coding agent starts or acts in the folder", (
        "hook.runs-program", "hook.other-handler", "hook.toml-not-read", "hook.grants-permission",
        "setting.runs-program", "setting.enables-mcp-servers", "setting.plugins", "setting.redirecting-env",
        "toml.setting", "plugin.runs-program", "plugin.server", "plugin.bundle-url", "marketplace.runs-program",
        "skill.load-command", "copilot.extension", "agent.auth-command", "env.redirects-agent",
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
    # What the project's build files run (project_runs.py): scan-repo finds these only with --build-files.
    ("build", "When the folder's packages are installed or built, make reads its Makefile, or git runs hooks it "
              "keeps", (
        "project.install-script", "project.setup-script", "project.build-backend", "project.build-program",
        "project.tool-setting", "project.make-shell", "project.git-hook", "project.submodule",
        "project.lookalike-dependency",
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
    "script.starts-agent", "script.decodes-and-runs", "script.reads-credentials", "script.oversized",
    "skill.bundled-packages", "skill.frontmatter-order", "hook.same-command",
    "setting.allows-command", "setting.allows-secret-path", "skill.archive", "skill.pdf-action",
    "skill.name", "skill.yaml-tag", "skill.vendor-claim", "skill.broad-trigger", "skill.encoded-text",
    "skill.undeclared-host", "skill.hidden-script", "skill.disguised-file", "skill.svg-script",
    "skill.notebook-hidden", "script.runs-command", "script.hidden-launch", "file.blank-run",
    "setting.registry-env", "devcontainer.host-access", "package.protection-off", "git.ref-name",
    "setting.remote-instructions", "file.campaign-marker",
    "mcp.plain-http", "mcp.hidden-folder", "script.chain-read", "skill.many-files", "skill.large-file",
    "setting.permission-conflict", "setting.no-deny-list",
)
MOMENT_OF = {rule: key for key, _, rules in MOMENTS for rule in rules}
BUILD = MOMENTS[-1][:2]  # the key and the title of the build files' moment
MAX_SHOWN = 200  # findings printed for one moment in the text output; JSON holds all of them


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("folder", nargs="?", default=".", metavar="FOLDER",
                        help="the folder to look at (default: the current folder)")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="output format (default text)")


def runs_by_itself(scan: repo_scan.RepoScan) -> dict[str, list[repo_scan.Finding]]:
    """The findings that mean a program runs unasked, by moment, each moment's worst first."""
    found: dict[str, list[repo_scan.Finding]] = {key: [] for key, _, _ in MOMENTS}
    build = {file for file, kind, _ in scan.files if kind == repo_scan.BUILD}
    for finding in scan.findings:
        moment = MOMENT_OF.get(finding.rule)
        # What the command reader says of a build file's command, or of a script it runs, belongs to the moment
        # that command runs at: it is the reason to read the line above it.
        if moment is None and finding.rule.startswith((repo_scan.COMMAND_RULES, repo_scan.SCRIPT_RULES)) \
                and finding.file in build:
            moment = BUILD[0]
        if moment is not None:
            found[moment].append(finding)
    for findings in found.values():
        findings.sort(key=lambda finding: (-SEVERITY_ORDER[finding.level], finding.file, finding.line or 0))
    return found


def run(args: argparse.Namespace) -> int:
    folder = full_path(args.folder)
    if not args.folder.strip() or not os.path.isdir(folder):
        raise CommandError(f"{args.folder} is not a folder")
    # No accept file: the folder does not say what it may run.
    scan = repo_scan.scan_repository(folder, build_files=True)
    found = runs_by_itself(scan)
    total = sum(len(findings) for findings in found.values())
    not_read, not_read_count = scan.not_read, scan.not_read_count
    build_files = sum(kind == repo_scan.BUILD for _, kind, _ in scan.files)
    agent_files = len(scan.files) - build_files
    code = EXIT_ERROR if not_read_count else EXIT_FAIL if total else EXIT_OK
    verdict = {EXIT_ERROR: "error", EXIT_FAIL: "runs-by-itself", EXIT_OK: "nothing-found"}[code]
    others = len(scan.findings) - total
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
            "other_findings": others,
            "files": agent_files,
            "build_files": build_files,
            "not_checked": [{"file": skipped.file, "why": skipped.why} for skipped in not_read],
            "not_checked_count": not_read_count,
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
    if not_read:
        print("Not checked:")
        for skipped in not_read:
            print(f"  {skipped.file}: {skipped.why}")
        if not_read_count > len(not_read):
            print(f"  ... and {not_read_count - len(not_read)} more")
    print(f"Looked at {agent_files} agent file(s) and {build_files} build file(s) in "
          f"{printable(args.folder, limit=300)}: {total} finding(s) of something that runs by itself, {others} other "
          f"finding(s), {not_read_count} file(s) not checked.")
    if code == EXIT_ERROR:
        print(f"Result: ERROR: {not_read_count} file(s) or folder(s) could not be checked, so this says "
              "nothing about them")
    elif code == EXIT_FAIL:
        print("Result: this folder runs something by itself. Read each line above before you work in it")
    else:
        print("Result: nothing found that runs by itself")
    if others:
        print("Next: agent-sentinel scan-repo shows the other findings (what the folder's files tell an agent)")
    print(NOTE)
    return code
