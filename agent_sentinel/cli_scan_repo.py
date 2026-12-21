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

The accept file of the scanned folder is the repository's own: whoever can
change the repository can change it. It is read by default, because that is
what it is for on a developer's machine, and every output then says in so
many words that the result holds only by it ("passed, with N finding(s)
accepted by the repository's own ..."; "accepted_by_own_file" in JSON, the
same in a SARIF log's properties and notes). --no-accept reads no accept
file: that is the way to check a change somebody else wrote, such as a pull
request, which could otherwise accept its own findings. --accept-file FILE
reads another file in its place; one inside the scanned folder is still the
repository's own, and is said to be.

--format sarif writes one SARIF 2.1.0 log (sarif.py), for a repository's code
scanning: one result per finding with its rule id, level, file and line. An
accepted finding is a result too, with a suppression that says so. A file
that was not checked is a notification of the run, which then did not
succeed. --format gitlab writes one GitLab Code Quality array for a
repository root. It withholds the report on an incomplete scan or an
unrepresentable finding. A report error exits 2 in that format.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from . import clients, repo_scan
from .cli_common import EXIT_ERROR, EXIT_FAIL, EXIT_OK, CommandError, full_path, json_document
from .detector import SEVERITY_ORDER
from .textutil import printable

NOTE = ("A hygiene check with pattern rules, not malware detection: a clean result does not say that the "
        "repository is safe.")
MAX_FOLDERS_IN_A_NOTE = 20  # folders not entered, or chat logs or compiled code git ignores, named in one SARIF note
# The heading of the registries a server entry names that are no finding (repo_scan.RepoScan.registries).
OTHER_REGISTRY = "Another registry (no finding by itself)"
# The heading of the chat logs git ignores (repo_scan.RepoScan.ignored_chat_logs), which are no finding.
IGNORED_CHAT_LOGS = "Chat logs git ignores (no finding: they stay out of the repository)"
# The heading of the compiled code git ignores (repo_scan.RepoScan.ignored_compiled), which is no finding.
IGNORED_COMPILED = "Compiled code git ignores (no finding: it stays out of the repository)"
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
  2  an agent file or folder could not be checked, or the options or the accept file are wrong

accepting a finding:
  Documentation that quotes an attack is reported like an attack. To accept a finding you have read,
  name its rule and file in {repo_scan.ACCEPT_FILE} at the top of the scanned folder:
    {{"version": 1, "accepted": [{{"rule": "RULE", "file": "FILE", "sha256": "SHA256", "reason": "why"}}]}}
  With "sha256" (--format json gives each file's) the entry holds only while the file is unchanged;
  with "expires": "YYYY-MM-DD" it holds until that day (UTC), and from then on the finding counts again.
  An accepted finding is still printed and counted, never dropped. The file is the repository's own, so
  whoever can change the repository can change it: --no-accept reads none, which is how to check a
  change somebody else wrote (a pull request).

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
    parser.add_argument("--no-accept", action="store_true",
                        help=f"read no accept file, not even {repo_scan.ACCEPT_FILE} in FOLDER: every finding counts")
    parser.add_argument("--format", choices=("text", "json", "sarif", "gitlab"), default="text",
                        help="output format (default text). Use sarif for a SARIF 2.1.0 log or gitlab for a GitLab "
                             "Code Quality report from the repository root")


def run(args: argparse.Namespace) -> int:
    folder = full_path(args.folder)
    if not os.path.isdir(folder):
        raise CommandError(f"{args.folder} is not a folder")
    if args.no_accept and args.accept_file is not None:
        raise CommandError("--no-accept reads no accept file, and --accept-file names one: give one of the two")
    accept_file, accepted, own = (None, [], False) if args.no_accept else _accepted(folder, args.accept_file)
    scan = repo_scan.scan_repository(folder, accepted)
    counted = [finding for finding in scan.open_findings()
               if args.fail_on is None or repo_scan.reaches(finding, args.fail_on)]
    if scan.not_read_count:
        code = EXIT_ERROR
    else:
        code = EXIT_FAIL if counted else EXIT_OK
    verdict = {EXIT_ERROR: "error", EXIT_FAIL: "failed", EXIT_OK: "passed"}[code]
    by = _AcceptedBy(accept_file, own, sum(finding.accepted for finding in scan.findings))
    if args.format == "json":
        print(json_document(as_json(scan, args, verdict, by)))
    elif args.format == "gitlab":
        print(_gitlab_report(scan, by))
    elif args.format == "sarif":
        _print_sarif(scan, args, verdict, by, folder, code)
    else:
        _print_text(scan, args, verdict, len(counted), by)
    return code


@dataclass(frozen=True)
class _AcceptedBy:
    """The accept file of a run: its name as given or found (None for none), whether it is a file of the scanned
    folder, which whoever wrote the scanned files could write too, and how many findings it accepted."""

    file: str | None
    own: bool
    count: int

    @property
    def shown(self) -> str:
        return printable(self.file, limit=200) if self.file is not None else ""

    @property
    def own_count(self) -> int:
        """The findings the repository's own file accepted: the ones nobody outside the repository agreed to."""
        return self.count if self.own else 0

    def said(self) -> str:
        """In words nobody can miss, for the result line and a SARIF note; "" when nothing was accepted."""
        if not self.count:
            return ""
        whose = "the repository's own " if self.own else ""
        return f"with {self.count} finding(s) accepted by {whose}{self.shown}"


def _accepted(folder: str, given: str | None) -> tuple[str | None, list[repo_scan.Accepted], bool]:
    """(the accept file's name as given or found, its entries, whether it is a file of the scanned folder);
    (None, [], False) when there is none."""
    path = Path(full_path(given)) if given is not None else Path(folder) / repo_scan.ACCEPT_FILE
    if given is None and not os.path.lexists(path):
        return None, [], False
    try:
        entries = repo_scan.read_accept_file(path)
    except repo_scan.AcceptFileError as exc:
        raise CommandError(f"{exc}. No finding was accepted, and nothing was scanned") from exc
    # By where the file really is: a path that leads into the scanned folder names a file of the repository.
    own = given is None or clients.inside_folder(os.path.realpath(path), os.path.realpath(folder))
    return (given if given is not None else repo_scan.ACCEPT_FILE), entries, own


def _level_counts(findings: list[repo_scan.Finding]) -> str:
    counts = Counter(finding.level for finding in findings)
    named = [f"{counts[level]} {level}" for level in sorted(counts, key=SEVERITY_ORDER.__getitem__, reverse=True)]
    return f" ({', '.join(named)})" if named else ""


def _print_text(scan: repo_scan.RepoScan, args: argparse.Namespace, verdict: str, counted: int,
                by: _AcceptedBy) -> None:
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
        print(f"An entry of {by.shown} accepts nothing ({why}): {entry.rule} in "
              f"{printable(entry.file, limit=200)}")
    if scan.not_entered_count:
        more = scan.not_entered_count - len(scan.not_entered)
        print(f"Not entered: {', '.join(scan.not_entered)}" + (f" and {more} more" if more else ""))
    if scan.binary_files:
        print(f"Not read as text: {scan.binary_files} file(s) beside a skill that start like a binary file")
    if scan.ignored_chat_logs:
        more = scan.ignored_chat_logs_count - len(scan.ignored_chat_logs)
        print(f"{IGNORED_CHAT_LOGS}: {', '.join(scan.ignored_chat_logs)}" + (f" and {more} more" if more else ""))
    if scan.ignored_compiled:
        more = scan.ignored_compiled_count - len(scan.ignored_compiled)
        print(f"{IGNORED_COMPILED}: {', '.join(scan.ignored_compiled)}" + (f" and {more} more" if more else ""))
    if scan.registries:
        print(f"{OTHER_REGISTRY}:")
        for file, said in scan.registries:
            print(f"  {file}: {said}")
        if scan.registries_count > len(scan.registries):
            print(f"  ... and {scan.registries_count - len(scan.registries)} more")
    opened = scan.open_findings()
    print(f"Checked {len(scan.files)} agent file(s) in {printable(args.folder, limit=300)}: {len(opened)} finding(s)"
          f"{_level_counts(opened)}, {by.count} accepted, {scan.not_read_count} file(s) not checked"
          f"{_not_entered(scan)}.")
    print(_verdict(verdict, args.fail_on, counted, scan.not_read_count, by))
    print(_next_step(verdict))
    print(NOTE)


def _next_step(verdict: str) -> str:
    """What to do after this run, in one line (since 0.64): the line before the note, in text output only."""
    if verdict == "error":
        return ("Next: the lines under \"Not checked:\" say why each file could not be checked; mend them and run it "
                "again (a file it cannot check never passes)")
    if verdict == "failed":
        return ("Next: read each finding in its file. One you have read and judged harmless (documentation that "
                f"quotes an attack) can be accepted in {repo_scan.ACCEPT_FILE} by its rule, file and the file's sha256 "
                "(--format json gives it): see agent-sentinel scan-repo --help")
    return ("Next: check every pull request the same way with the GitHub Action (GUIDE.md's \"In CI: SARIF and a "
            "GitHub Action\")")


def _not_entered(scan: repo_scan.RepoScan) -> str:
    """The part of the summary line for the folders that are not entered by design; "" when there is none."""
    if not scan.not_entered_count:
        return ""
    return (f", {scan.not_entered_count} folder(s) of version control or installed packages not entered (agent "
            "files in them are not checked)")


def _verdict(verdict: str, fail_on: str | None, counted: int, not_read: int, by: _AcceptedBy) -> str:
    threshold = f"--fail-on {fail_on}" if fail_on else "any finding fails; --fail-on LEVEL sets a level"
    if verdict == "error":
        return (f"Result: ERROR: {not_read} agent file(s) or folder(s) could not be checked, so this run says nothing "
                f"about them ({counted} finding(s) counted in the others)")
    if verdict == "failed":
        return f"Result: FAILED ({threshold}; {counted} finding(s) counted)"
    if by.count:
        return f"Result: passed, {by.said()} ({threshold}; nothing else counted)"
    return f"Result: passed ({threshold}; nothing counted)"


MAX_GITLAB_FINDINGS = 5_000
_GITLAB_SEVERITY = {"low": "minor", "medium": "major", "high": "critical"}


def _rule_summary(rule_id: str) -> str:
    rule = repo_scan.rule_of(rule_id)
    if rule is None:
        raise CommandError("Unknown scan rule. No report written.")
    return rule.summary


def _gitlab_report(scan: repo_scan.RepoScan, by: _AcceptedBy) -> str:
    """One Code Quality array, or no report. An empty array means a completed scan with no findings."""
    from . import leaks

    if scan.not_read_count:
        raise CommandError(f"{scan.not_read_count} file(s) or folder(s) not checked. "
                           "No GitLab report written. Run scan-repo --format json for details.")
    if len(scan.findings) > MAX_GITLAB_FINDINGS:
        raise CommandError(f"GitLab report exceeds the limit of {MAX_GITLAB_FINDINGS} findings. "
                           "Run scan-repo --format json for details.")

    rows = []
    seen: Counter[tuple[str, str]] = Counter()
    checked: set[str] = set()
    for finding in sorted(scan.findings, key=lambda f: (f.file, f.rule, f.line or 1)):
        path = finding.file
        if path not in checked:
            # The scanner displays controls as backslash escapes and adds a suffix to truncated paths.
            # Neither form can point GitLab to the original file. Never send a masked path as a location.
            if (len(path) > repo_scan.MAX_PATH_CHARS or "\\" in path or ":" in path
                    or any(part in ("", ".", "..") for part in path.split("/"))
                    or printable(path, limit=repo_scan.MAX_PATH_CHARS) != path or leaks.find_secrets(path)):
                raise CommandError("A finding has a path unsuitable for GitLab. No report written.")
            checked.add(path)

        # Use the rule catalogue, never excerpts, commands, or the accept file's free text.
        description = _rule_summary(finding.rule)
        severity = _GITLAB_SEVERITY[finding.level]
        if finding.line is None:
            description += " (file-level finding)"
        if finding.accepted:
            owner = "the repository's own file" if by.own else "an external file"
            description += f" (accepted by {owner})"
            severity = "info"

        # Keep identity across line shifts. Distinguish repeated hits without hashing private content.
        name = "agent-sentinel/" + finding.rule
        seen[path, name] += 1
        identity = "\0".join((name, path, str(seen[path, name])))
        rows.append({"check_name": name, "description": description, "severity": severity,
                     "fingerprint": hashlib.sha256(identity.encode("utf-8")).hexdigest(),
                     "location": {"path": path, "lines": {"begin": finding.line or 1}}})
    return json.dumps(rows, ensure_ascii=True, separators=(",", ":"))


def sarif_findings(scan: repo_scan.RepoScan, folder: str, by: _AcceptedBy) -> list[tuple]:
    """The findings as plain data for sarif.log: (rule, level, message, file, line, why it was accepted).

    Every finding is in the list, an accepted one too: it carries why, and
    the log marks it as suppressed. The file is the one in the scanned
    folder, so that the log names it by its path from the folder the command
    runs in (in CI, the repository's root).
    """
    whose = "the repository's own " if by.own else ""
    where = f"accepted in {whose}{by.file} for " if by.file is not None else "accepted for "
    return [(finding.rule, finding.level, finding.message, os.path.join(folder, *finding.file.split("/")),
             finding.line, where + finding.accepted_for if finding.accepted else None)
            for finding in scan.findings]


def sarif_notes(scan: repo_scan.RepoScan, by: _AcceptedBy) -> list[str]:
    """What the run has to say that is no finding, as the text output says it."""
    notes = [by.said()] if by.count else []
    notes += [f"not checked: {skipped.file}: {skipped.why}" for skipped in scan.not_read]
    if scan.not_read_count > len(scan.not_read):
        notes.append(f"not checked: {scan.not_read_count - len(scan.not_read)} more file(s)")
    notes += [f"an entry of {by.shown} accepts nothing ({why}): {entry.rule} in "
              f"{printable(entry.file, limit=200)}" for entry, why in scan.unused_accepted]
    if scan.not_entered_count:
        notes.append(f"not entered: {scan.not_entered_count} folder(s) of version control or installed packages "
                     "(agent files in them are not checked): " + ", ".join(scan.not_entered[:MAX_FOLDERS_IN_A_NOTE]))
    if scan.binary_files:
        notes.append(f"not read as text: {scan.binary_files} file(s) beside a skill that start like a binary file")
    if scan.ignored_chat_logs:
        notes.append(f"{IGNORED_CHAT_LOGS}: {scan.ignored_chat_logs_count}: "
                     + ", ".join(scan.ignored_chat_logs[:MAX_FOLDERS_IN_A_NOTE]))
    if scan.ignored_compiled:
        notes.append(f"{IGNORED_COMPILED}: {scan.ignored_compiled_count}: "
                     + ", ".join(scan.ignored_compiled[:MAX_FOLDERS_IN_A_NOTE]))
    notes += [f"{OTHER_REGISTRY}: {file}: {said}" for file, said in scan.registries]
    if scan.registries_count > len(scan.registries):
        notes.append(f"{OTHER_REGISTRY}: {scan.registries_count - len(scan.registries)} more")
    return notes + [NOTE]


def _print_sarif(scan: repo_scan.RepoScan, args: argparse.Namespace, verdict: str, by: _AcceptedBy,
                 folder: str, code: int) -> None:
    from . import sarif  # here: only this output needs it

    rules = [sarif.Rule(rule, _rule_summary(rule), NOTE)
             for rule in dict.fromkeys(finding.rule for finding in scan.findings)]
    document = sarif.log(
        "scan-repo", sarif_findings(scan, folder, by), rules, exit_code=code,
        successful=not scan.not_read_count, notes=sarif_notes(scan, by),
        properties={"verdict": verdict, "threshold": args.fail_on,
                    "thresholdFrom": "fail-on" if args.fail_on else "default", "files": len(scan.files),
                    "accepted": by.count, "acceptedByOwnFile": by.own_count,
                    "notChecked": scan.not_read_count, "notEntered": scan.not_entered_count})
    print(sarif.dumps(document))


def as_json(scan: repo_scan.RepoScan, args: argparse.Namespace, verdict: str, by: _AcceptedBy) -> dict:
    """The run as JSON. "findings" is the one list of findings; an accepted one is in it, marked.

    "accepted_by_own_file" counts the findings a file of the scanned folder accepted: a "passed" with a
    number there holds only by what the repository says about itself.
    """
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
        "other_registries": [{"file": file, "said": said} for file, said in scan.registries],
        "other_registries_count": scan.registries_count,
        "ignored_chat_logs": scan.ignored_chat_logs,
        "ignored_chat_logs_count": scan.ignored_chat_logs_count,
        "ignored_compiled": scan.ignored_compiled,
        "ignored_compiled_count": scan.ignored_compiled_count,
        "accept_file": printable(by.file, limit=500) if by.file is not None else None,
        "accept_file_in_folder": by.own,
        "accepted_count": by.count,
        "accepted_by_own_file": by.own_count,
        "unused_accepted": [
            {"rule": entry.rule, "file": printable(entry.file, limit=500), "why": why}
            for entry, why in scan.unused_accepted
        ],
        "note": NOTE,
    }
