"""`agent-sentinel scan-repo`: check a repository's agent files before an agent reads them.

    agent-sentinel scan-repo
    agent-sentinel scan-repo path/to/repository --fail-on medium
    agent-sentinel scan-repo --format json

The folder (default: the current one) is searched for the files that steer
an agent: instruction files (AGENTS.md, CLAUDE.md, rules files), skills, hook
and settings files, and MCP configurations (repo_scan.AGENT_FILES). Each is
read and checked with what the project already has: the detector for text,
the command reader for the commands a hook or a setting runs, and doctor's
launch checks and advisory list for server entries. Nothing a file names is
started, no link is followed out of the folder, and git is not needed.

A hygiene check, not malware detection: the last line of every text output
says so, and so does "note" in the JSON output.

Exit codes, as `scan` has them. Without --fail-on, 1 when anything is found,
at any level. With it, 1 only when a finding reaches the level, so the
command can gate a commit or a CI job. 2 when an agent file could not be
checked (too large, unreadable, not strict JSON, a link out of the folder,
past a limit) or the options or the accept file are wrong; the other files
are still checked. A finding the accept file names (repo_scan.ACCEPT_FILE)
is not counted, but it is still printed, marked, and counted as accepted.
"""

from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from pathlib import Path

from . import repo_scan
from .cli_common import EXIT_ERROR, EXIT_FAIL, EXIT_OK, CommandError, full_path
from .detector import SEVERITY_ORDER
from .textutil import printable

NOTE = ("A hygiene check with pattern rules, not malware detection: a clean result does not say that the "
        "repository is safe.")
HELP = "check a repository's agent files (instructions, skills, hooks, MCP configurations)"
DESCRIPTION = (
    "Check the files of a repository that steer an agent, before an agent reads them: instruction files "
    "(AGENTS.md, CLAUDE.md, rules files), skills, hook and settings files, and MCP configurations. Nothing a "
    "file names is run, and no link is followed out of the folder. " + NOTE
)
EPILOG = f"""\
exit codes:
  0  nothing found (with --fail-on: nothing at or above the level)
  1  something found (with --fail-on: a finding at or above the level)
  2  an agent file could not be checked, or the options or the accept file are wrong

accepting a finding:
  Documentation that quotes an attack is reported like an attack. To accept a finding you have read,
  name its rule and file in {repo_scan.ACCEPT_FILE} at the top of the scanned folder:
    {{"version": 1, "accepted": [{{"rule": "RULE", "file": "FILE", "sha256": "SHA256", "reason": "why"}}]}}
  With "sha256" (--format json gives each file's) the entry holds only while the file is unchanged.
  An accepted finding is still printed and counted, never dropped.

examples:
  agent-sentinel scan-repo
  agent-sentinel scan-repo ../cloned-repository --fail-on high
  agent-sentinel scan-repo --format json
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("folder", nargs="?", default=".", metavar="FOLDER",
                        help="the repository to check (default: the current folder)")
    parser.add_argument("--fail-on", choices=tuple(SEVERITY_ORDER), metavar="LEVEL",
                        help="exit with 1 only for a finding of this level or higher (low, medium, high)")
    parser.add_argument("--accept-file", metavar="FILE",
                        help=f"the file that names accepted findings (default: {repo_scan.ACCEPT_FILE} in FOLDER, "
                             "when there is one)")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="output format (default text)")


def run(args: argparse.Namespace) -> int:
    folder = full_path(args.folder)
    if not os.path.isdir(folder):
        raise CommandError(f"{args.folder} is not a folder")
    accept_file, accepted = _accepted(folder, args.accept_file)
    scan = repo_scan.scan_repository(folder, accepted)
    counted = [finding for finding in scan.open_findings()
               if args.fail_on is None or repo_scan.reaches(finding, args.fail_on)]
    if scan.not_read_count:
        code = EXIT_ERROR
    else:
        code = EXIT_FAIL if counted else EXIT_OK
    verdict = {EXIT_ERROR: "error", EXIT_FAIL: "failed", EXIT_OK: "passed"}[code]
    if args.format == "json":
        print(json.dumps(as_json(scan, args, verdict, accept_file), ensure_ascii=True, indent=2))
    else:
        _print_text(scan, args, verdict, len(counted), accept_file)
    return code


def _accepted(folder: str, given: str | None) -> tuple[str | None, list[repo_scan.Accepted]]:
    """(the accept file's name as given or found, its entries); (None, []) when there is none."""
    path = Path(full_path(given)) if given is not None else Path(folder) / repo_scan.ACCEPT_FILE
    if given is None and not os.path.lexists(path):
        return None, []
    try:
        return (given if given is not None else repo_scan.ACCEPT_FILE), repo_scan.read_accept_file(path)
    except repo_scan.AcceptFileError as exc:
        raise CommandError(f"{exc}. No finding was accepted, and nothing was scanned") from exc


def _level_counts(findings: list[repo_scan.Finding]) -> str:
    counts = Counter(finding.level for finding in findings)
    named = [f"{counts[level]} {level}" for level in sorted(counts, key=SEVERITY_ORDER.__getitem__, reverse=True)]
    return f" ({', '.join(named)})" if named else ""


def _print_text(scan: repo_scan.RepoScan, args: argparse.Namespace, verdict: str, counted: int,
                accept_file: str | None) -> None:
    kinds = {file: kind for file, kind, _ in scan.files}
    by_file: dict[str, list[repo_scan.Finding]] = {}
    for finding in scan.findings:
        by_file.setdefault(finding.file, []).append(finding)
    for file, findings in by_file.items():
        print(f"{file} ({repo_scan.KIND_TEXT[kinds[file]]})")  # every finding is about a file that was read
        for finding in findings:
            mark = finding.level.upper()
            if finding.accepted:
                mark = f"accepted for {finding.accepted_for}, {finding.level}"
            line = f" line {finding.line}" if finding.line is not None else ""
            print(f"  [{mark}] {finding.rule}{line}: {finding.message}")
    if scan.not_read:
        print("Not checked:")
        for skipped in scan.not_read:
            print(f"  {skipped.file}: {skipped.why}")
        if scan.not_read_count > len(scan.not_read):
            print(f"  ... and {scan.not_read_count - len(scan.not_read)} more")
    for entry, why in scan.unused_accepted:
        print(f"An entry of {printable(accept_file, limit=200)} accepts nothing ({why}): {entry.rule} in "
              f"{printable(entry.file, limit=200)}")
    if scan.not_entered_count:
        more = scan.not_entered_count - len(scan.not_entered)
        print(f"Not entered: {', '.join(scan.not_entered)}" + (f" and {more} more" if more else ""))
    if scan.binary_files:
        print(f"Not read as text: {scan.binary_files} file(s) beside a skill or in a rules folder that start like "
              "a binary file")
    opened, accepted = scan.open_findings(), [finding for finding in scan.findings if finding.accepted]
    print(f"Checked {len(scan.files)} agent file(s) in {printable(args.folder, limit=300)}: {len(opened)} finding(s)"
          f"{_level_counts(opened)}, {len(accepted)} accepted, {scan.not_read_count} file(s) not checked.")
    print(_verdict(verdict, args.fail_on, counted, scan.not_read_count))
    print(NOTE)


def _verdict(verdict: str, fail_on: str | None, counted: int, not_read: int) -> str:
    threshold = f"--fail-on {fail_on}" if fail_on else "any finding fails; --fail-on LEVEL sets a level"
    if verdict == "error":
        return (f"Result: ERROR: {not_read} agent file(s) could not be checked, so this run says nothing about them "
                f"({counted} finding(s) counted in the others)")
    if verdict == "failed":
        return f"Result: FAILED ({threshold}; {counted} finding(s) counted)"
    return f"Result: passed ({threshold}; nothing counted)"


def as_json(scan: repo_scan.RepoScan, args: argparse.Namespace, verdict: str, accept_file: str | None) -> dict:
    """The run as JSON. "findings" is the one list of findings; an accepted one is in it, marked."""
    return {
        "verdict": verdict,
        "threshold": args.fail_on,
        "threshold_from": "fail-on" if args.fail_on else "default",
        "folder": printable(args.folder, limit=500),
        "findings": [
            {"rule": finding.rule, "level": finding.level, "message": finding.message, "file": finding.file,
             "line": finding.line, "accepted": finding.accepted, "accepted_for": finding.accepted_for or None}
            for finding in scan.findings
        ],
        "files": [{"file": file, "kind": kind, "sha256": digest} for file, kind, digest in scan.files],
        "not_checked": [{"file": skipped.file, "why": skipped.why} for skipped in scan.not_read],
        "not_checked_count": scan.not_read_count,
        "not_entered": scan.not_entered,
        "not_entered_count": scan.not_entered_count,
        "binary_files_not_read": scan.binary_files,
        "accept_file": printable(accept_file, limit=500) if accept_file is not None else None,
        "unused_accepted": [
            {"rule": entry.rule, "file": printable(entry.file, limit=500), "why": why}
            for entry, why in scan.unused_accepted
        ],
        "note": NOTE,
    }
