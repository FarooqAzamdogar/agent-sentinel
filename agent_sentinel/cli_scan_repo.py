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

A change checked against the state before it. --write-base FILE
writes the identities of this run's findings: for each, a SHA-256 of its rule,
its file and its place among the findings of that rule in that file, with the
rule and the file beside it. No message, excerpt or line is in it. Run it on
the revision you trust (a pull request's base). --base FILE then reads that
file while the changed folder is scanned: a finding whose identity the base
has is "unchanged", one it has not is "introduced", and an identity only the
base has is "resolved". Old findings in files the change left alone stay in
view without failing a change that did not make them.
What a finding says is part of its identity, as a hash, so one whose content
a change edits (another command in the same hook) is introduced, with the old
one resolved. A message quotes part of a line at most, so the base also keeps
each file's SHA-256: a finding the base has, in a file that is no longer byte
for byte the file the base saw, is "changed", and counts like an introduced
one. Only a file the change did not touch keeps its old findings out of the
verdict: whoever edits an agent file answers for what is in it. The base
file must lie outside the scanned folder, where the change cannot rewrite it,
and neither option is given when a file could not be checked. The run that
writes a base still exits 1 when it finds something: that is what a base is
for, so let that step of a CI job go on.

A risk score, 0 to 100, sums the findings nobody accepted (RISK_POINTS for
each level, at most 100) into one number; the word beside it (risk_of) is the
level of the worst open finding. A run that could not check a file has no
score. It is a summary for a person or a dashboard, not the
gate: the exit code is still by --fail-on. --format markdown writes a report a
person reads in a pull request or a wiki, which names each finding by its
rule's summary and never by text of the repository. --format cyclonedx writes
an inventory in place of a report: the agent files read, each with its
SHA-256, and the packages and remote servers they name, as a CycloneDX 1.6
bill of materials (cyclonedx.py). --report FORMAT=FILE,
which may be given more than once, writes further reports of the same run
(json, sarif, gitlab, markdown, html, cyclonedx) beside the one --format prints. A file this
command writes (a report, a base) must be a new one: it never overwrites, and
it says on stderr where it wrote. A report that cannot be made is not written
and makes the run an error; the others are still written.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from . import clients, jsonutil, repo_scan, stderr_lines
from .cli_common import EXIT_ERROR, EXIT_FAIL, EXIT_OK, CommandError, full_path, json_document
from .detector import SEVERITY_ORDER
from .textutil import printable

NOTE = ("A hygiene check with pattern rules, not malware detection: a clean result does not say that the "
        "repository is safe.")
# The points of one open finding by its level; a run's score is their sum, at most 100.
RISK_POINTS = {"low": 4, "medium": 15, "high": 60}
# What to do, by the word beside the score: the level of the worst open finding, or "none".
RISK_ADVICE = {
    "high": "do not let an agent work in this folder before each high finding is read",
    "medium": "read the findings before an agent works in this folder",
    "low": "little was found; read it when you can",
    "none": "no open finding",
}
REPORT_FORMATS = ("json", "sarif", "gitlab", "markdown", "html", "cyclonedx")
BASE_VERSION = 1
MAX_BASE_BYTES = 8 * 1024 * 1024
MAX_BASE_FINDINGS = 50_000
_BASE_KEYS = frozenset({"version", "tool", "findings"})
_BASE_ENTRY_KEYS = frozenset({"id", "rule", "file", "sha256"})
_BASE_SHA256 = re.compile(r"[0-9a-f]{64}|")  # "" for a finding about a name that is no file that was read
_BASE_RULE = re.compile(r"[a-z][a-z0-9_.-]{0,99}")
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

checking a change against the state before it:
  On the revision you trust (a pull request's base), write what is there already (this run exits 1
  when it finds something, as any run does: let that step go on):
    agent-sentinel scan-repo --no-accept --write-base ../base.json
  On the change, count only what it introduces:
    agent-sentinel scan-repo --no-accept --base ../base.json --fail-on medium
  A finding in a file the change edited counts too ("changed"). The base file holds a hash, the rule, the
  file and the file's SHA-256 for each finding, and no text of the repository. Keep
  it outside the scanned folder: one inside it is refused, because the change could rewrite it.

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
    parser.add_argument("--format", choices=("text", "json", "sarif", "gitlab", "markdown", "html", "cyclonedx"),
                        default="text",
                        help="output format (default text). Use sarif for a SARIF 2.1.0 log, gitlab for a GitLab "
                             "Code Quality report from the repository root, markdown for a report to read, "
                             "html for one page to open in a browser (no script, nothing fetched), or cyclonedx "
                             "for an inventory of the agent files and of the packages and remote servers they "
                             "name, as a CycloneDX 1.6 bill of materials")
    parser.add_argument("--build-files", action="store_true",
                        help="also report what the project's build files run as a side effect of an everyday "
                             "command: the install scripts of package.json, composer.json and pdm, setup.py, "
                             "a build backend or hook of the folder in pyproject.toml, build.rs, settings.gradle, a "
                             "Gemfile, .cargo/config.toml, a Gradle or Maven wrapper, $(shell ...) in a Makefile, "
                             "git hooks kept in the folder, risky submodules (the rules project.*), and what the "
                             "scripts they run do")
    parser.add_argument("--report", action="append", default=[], metavar="FORMAT=FILE",
                        help="also write a report of this run to a new file FILE, as json, sarif, gitlab, "
                             "markdown, html or cyclonedx; may be given more than once, each with a FILE of its own")
    parser.add_argument("--write-base", metavar="FILE",
                        help="also write the identities of this run's findings to FILE (a hash, the rule and the "
                             "file of each; no text of the repository), for a later run's --base. FILE must be "
                             "a new file outside FOLDER")
    parser.add_argument("--base", metavar="FILE",
                        help="a file an earlier run wrote with --write-base on the revision you trust: only a "
                             "finding it does not have, or one in a file that changed since, counts (text and "
                             "json formats). FILE must be outside FOLDER")


def run(args: argparse.Namespace) -> int:
    folder = full_path(args.folder)
    if not args.folder.strip() or not os.path.isdir(folder):
        raise CommandError(f"{args.folder} is not a folder")
    if args.no_accept and args.accept_file is not None:
        raise CommandError("--no-accept reads no accept file, and --accept-file names one: give one of the two")
    reports = _reports_asked(args.report, (args.base, args.write_base))
    if args.base is not None and (args.format not in ("text", "json") or any(kind != "json" for kind, _ in reports)):
        raise CommandError("--base is shown in the text and json formats only: leave --format out or give json, "
                           "and give --report json=FILE only")
    if args.base is not None and args.write_base is not None and _same_file(args.base, args.write_base):
        raise CommandError("--base and --write-base name the same file: the base you trust would be replaced by "
                           "the state that is checked against it")
    for option, given in (("--write-base", args.write_base), ("--base", args.base)):
        if given is not None and _inside(given, folder):
            raise CommandError(f"{option} names a file inside the scanned folder, which a change to the folder "
                               "could rewrite: keep it outside")
    for option, given in (("--write-base", args.write_base), *(("--report", path) for _, path in reports)):
        if given is not None:
            _new_file(option, given)
    base_ids = _read_base(args.base) if args.base is not None else None
    accept_file, accepted, own = (None, [], False) if args.no_accept else _accepted(folder, args.accept_file)
    scan = repo_scan.scan_repository(folder, accepted, build_files=args.build_files)
    identities = _identities(scan)
    compared = _Compared.of(scan, identities, base_ids) if base_ids is not None else None
    counted = [finding for finding in scan.open_findings()
               if (args.fail_on is None or repo_scan.reaches(finding, args.fail_on))
               and (compared is None or compared.status[id(finding)] in compared.COUNTED)]
    if scan.not_read_count:
        code = EXIT_ERROR
    else:
        code = EXIT_FAIL if counted else EXIT_OK
    verdict = {EXIT_ERROR: "error", EXIT_FAIL: "failed", EXIT_OK: "passed"}[code]
    by = _AcceptedBy(accept_file, own, sum(finding.accepted for finding in scan.findings))
    if (args.write_base is not None or compared is not None) and scan.not_read_count:
        raise CommandError(f"{scan.not_read_count} file(s) or folder(s) not checked, so this run cannot be a base "
                           "or be compared with one. Run scan-repo without --base and --write-base for details.")

    def rendered(kind: str) -> str:
        if kind == "json":
            document = as_json(scan, args, verdict, by)
            if compared is not None:
                document["base"] = compared.as_json(scan)
            return json_document(document)
        if kind == "gitlab":
            return _gitlab_report(scan, by)
        if kind == "sarif":
            return _sarif_text(scan, args, verdict, by, folder, code)
        if kind == "html":
            return _html(scan, args, verdict, by)
        if kind == "cyclonedx":
            from . import cyclonedx  # here: only this output needs it

            return cyclonedx.dumps(cyclonedx.bom(scan, os.path.basename(folder.rstrip("/\\")) or folder))
        return _markdown(scan, args, verdict, by)

    # A report that cannot be made (a GitLab report of an incomplete scan) is not written and makes the run
    # an error; the output and the other reports are still given, so that the run says what it found.
    failure: CommandError | None = None
    written = []
    for kind, path in reports:
        try:
            written.append((path, rendered(kind)))
        except CommandError as exc:
            failure = failure or exc
    if args.format == "text":
        _print_text(scan, args, verdict, len(counted), by, compared)
    else:
        print(rendered(args.format))
    for path, text in written:
        _write_file(path, text + "\n")
    if failure is not None:
        raise failure
    if args.write_base is not None:  # last: a run that could not say what it found leaves no base
        _write_base(args.write_base, scan, identities)
    return code


def _same_file(one: str, other: str) -> bool:
    """Whether two paths from the command line name one file, by where each really is."""
    return (os.path.normcase(os.path.realpath(full_path(one)))
            == os.path.normcase(os.path.realpath(full_path(other))))


def _inside(given: str, folder: str) -> bool:
    """Whether a path from the command line leads into the scanned folder: as it is written, by where it
    really is, or by a folder on the way to it that is the scanned one under another name (a share, a device
    path, a link). A link in the folder that leads out of it is written by the repository, so the path as
    written counts too."""
    path = full_path(given)
    for one in (path, os.path.realpath(path)):
        for other in (folder, os.path.realpath(folder)):
            if clients.inside_folder(one, other):
                return True
    parent = os.path.dirname(path)
    while True:
        try:
            if os.path.isdir(parent) and os.path.samefile(parent, folder):
                return True
        except OSError:
            pass
        above = os.path.dirname(parent)
        if above == parent:
            return False
        parent = above


def _new_file(option: str, given: str) -> None:
    """A file this run is to write must not be there yet: a command never overwrites one (as init, suggest and
    pins export do not), so that no option of this one can replace a policy, a settings file or a log."""
    if os.path.lexists(full_path(given)):
        raise CommandError(f"{full_path(given)} already exists; give {option} a new file name")


def _write_file(given: str, text: str) -> None:
    """Write a new file the command line names, and say on stderr where it is (stdout is the report's)."""
    path = full_path(given)
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except OSError as exc:
        raise CommandError(f"cannot write {printable(given, limit=200)}: "
                           f"{exc.strerror or type(exc).__name__}") from exc
    stderr_lines.say(f"agent-sentinel: wrote {printable(path, limit=500)}")


def risk_of(scan: repo_scan.RepoScan) -> tuple[int | None, str, str]:
    """(the score, 0 to 100; its word; what to do): by the findings nobody accepted.

    The word is the level of the worst open finding ("none" for none), so it never says more or less than
    the findings do: many medium findings raise the number, not the word. A run that could not check a file
    has no score (None, "unknown"): a number would say more than the run knows. What was accepted adds no
    points and is named in the advice, so that 0 is never read as "nothing here".
    """
    if scan.not_read_count:
        return None, "unknown", f"{scan.not_read_count} file(s) or folder(s) could not be checked"
    opened = scan.open_findings()
    score = min(100, sum(RISK_POINTS[finding.level] for finding in opened))
    word = max((finding.level for finding in opened), key=SEVERITY_ORDER.__getitem__, default="none")
    advice = RISK_ADVICE[word]
    accepted = sum(finding.accepted for finding in scan.findings)
    if accepted:
        advice += f" (accepted and not in the score: {accepted})"
    return score, word, advice


def _risk_said(scan: repo_scan.RepoScan) -> str:
    score, word, advice = risk_of(scan)
    return f"{'not known' if score is None else f'{score} of 100'} ({word}): {advice}"


def _reports_asked(given: list[str], others: tuple[str | None, ...] = ()) -> list[tuple[str, str]]:
    """(format, file) for each --report, as given. CommandError for one that is not FORMAT=FILE, a format that is
    not one of REPORT_FORMATS, or a file named twice (`others`: the base files, which no report may replace)."""
    asked = []
    files = {os.path.normcase(os.path.realpath(full_path(other))) for other in others if other is not None}
    for value in given:
        kind, equals, path = value.partition("=")
        if not equals or not path or kind not in REPORT_FORMATS:
            raise CommandError(f"--report takes FORMAT=FILE, with FORMAT one of {', '.join(REPORT_FORMATS)}: "
                               f"{printable(value, limit=200)}")
        full = os.path.normcase(os.path.realpath(full_path(path)))
        if full in files:
            raise CommandError(f"--report names {printable(path, limit=200)}, which another option of this run "
                               "names too: give each report a file of its own")
        files.add(full)
        asked.append((kind, path))
    return asked


_MARKDOWN_MARKS = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~&@:])")


def _markdown_text(text: str) -> str:
    """Text as Markdown shows it literally: every character that could start markup or HTML is escaped."""
    return _MARKDOWN_MARKS.sub(r"\\\1", printable(text, limit=500))


def _markdown(scan: repo_scan.RepoScan, args: argparse.Namespace, verdict: str, by: _AcceptedBy) -> str:
    """A report to read. A finding is named by its rule's summary (the rule catalogue), never by its message,
    which can quote the repository: a report is pasted where others read it, and where Markdown is drawn."""
    opened = scan.open_findings()
    lines = [
        "# agent-sentinel scan-repo", "",
        f"- **Result:** {verdict}" + (f" (--fail-on {args.fail_on})" if args.fail_on else ""),
        f"- **Risk score:** {_markdown_text(_risk_said(scan))}",
        f"- **Findings:** {len(opened)}{_markdown_text(_level_counts(opened))}, {by.count} accepted",
        f"- **Agent files checked:** {len(scan.files)}; not checked: {scan.not_read_count}",
        "",
    ]
    if scan.findings:
        lines += ["| Level | Rule | File | Line | What it means |", "|---|---|---|---|---|"]
        for finding in sorted(scan.findings, key=lambda f: (-SEVERITY_ORDER[f.level], f.file, f.line or 0)):
            level = finding.level + (" (accepted)" if finding.accepted else "")
            lines.append(f"| {_markdown_text(level)} | {_markdown_text(finding.rule)} | "
                         f"{_markdown_text(finding.file)} | {finding.line if finding.line is not None else ''} | "
                         f"{_markdown_text(_rule_summary(finding.rule))} |")
        lines.append("")
    if scan.not_read:
        lines += ["## Not checked", ""]
        lines += [f"- {_markdown_text(skipped.file)}: {_markdown_text(skipped.why)}" for skipped in scan.not_read]
        if scan.not_read_count > len(scan.not_read):
            lines.append(f"- and {scan.not_read_count - len(scan.not_read)} more")
        lines.append("")
    if by.count:
        lines += [_markdown_text(by.said()[0].upper() + by.said()[1:] + "."), ""]
    lines.append(_markdown_text(NOTE))
    return "\n".join(lines)


_HTML_STYLE = """
body{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:70rem;padding:0 1rem;color:#1b1f24;background:#fff}
h1{font-size:1.5rem;margin:0 0 1rem}h2{font-size:1.1rem;margin:1.5rem 0 .5rem}
.cards{display:flex;flex-wrap:wrap;gap:.75rem;margin:0 0 1rem}
.card{border:1px solid #d0d7de;border-radius:8px;padding:.6rem .9rem;min-width:9rem}
.card b{display:block;font-size:1.3rem}.card span{color:#57606a;font-size:.85rem}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #d0d7de;padding:.4rem .6rem;text-align:left;
vertical-align:top}th{background:#f6f8fa;font-size:.85rem}
td.file{font-family:ui-monospace,monospace;font-size:.85rem;word-break:break-all}
.level{border-radius:999px;padding:.1rem .6rem;font-size:.8rem;font-weight:600;white-space:nowrap}
.high{background:#ffebe9;color:#a40e26}.medium{background:#fff8c5;color:#7d4e00}.low{background:#ddf4ff;color:#0550ae}
.accepted{opacity:.6}.passed{color:#1a7f37}.failed,.error{color:#a40e26}
footer{margin-top:2rem;color:#57606a;font-size:.85rem}
""".strip()


def _html_text(text: object, limit: int = 500) -> str:
    """Text as a browser shows it literally: made printable, cut, and every character of markup escaped."""
    return html.escape(printable(str(text), limit=limit), quote=True)


def _html(scan: repo_scan.RepoScan, args: argparse.Namespace, verdict: str, by: _AcceptedBy) -> str:
    """One page to open in a browser: the result, the risk score, the counts and a table of the findings.

    Like the Markdown report it names a finding by its rule's summary, never by its message, which can quote
    the repository. The page holds no script, loads nothing (its policy says so to the browser as well) and
    every text in it is escaped: a file's name is the only text of the repository in it."""
    opened = scan.open_findings()
    levels = Counter(finding.level for finding in opened)
    cards = [(verdict, "result" + (f" (--fail-on {args.fail_on})" if args.fail_on else ""), verdict),
             (_risk_said(scan).split(":", 1)[0], "risk score", ""),
             *((str(levels[level]), f"{level} finding(s)", "") for level in ("high", "medium", "low")),
             (str(by.count), "accepted", ""), (str(len(scan.files)), "file(s) checked", ""),
             (str(scan.not_read_count), "not checked", "")]
    lines = [
        "<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>agent-sentinel scan-repo</title>", f"<style>{_HTML_STYLE}</style>", "</head>", "<body>",
        "<h1>agent-sentinel scan-repo</h1>", '<div class="cards">',
        *(f'<div class="card"><b class="{_html_text(mark)}">{_html_text(value)}</b><span>{_html_text(label)}</span>'
          "</div>" for value, label, mark in cards),
        "</div>", f"<p>{_html_text(_risk_said(scan))}</p>",
    ]
    if scan.findings:
        lines += ["<h2>Findings</h2>", "<table>",
                  "<tr><th>Level</th><th>Rule</th><th>File</th><th>Line</th><th>What it means</th></tr>"]
        for finding in sorted(scan.findings, key=lambda f: (-SEVERITY_ORDER[f.level], f.file, f.line or 0)):
            level = _html_text(finding.level)
            row = '<tr class="accepted">' if finding.accepted else "<tr>"
            said = level + (" (accepted)" if finding.accepted else "")
            lines.append(
                f'{row}<td><span class="level {level}">{said}</span></td><td>{_html_text(finding.rule)}</td>'
                f'<td class="file">{_html_text(finding.file)}</td>'
                f'<td>{finding.line if finding.line is not None else ""}</td>'
                f"<td>{_html_text(_rule_summary(finding.rule))}</td></tr>")
        lines.append("</table>")
    if scan.not_read:
        lines += ["<h2>Not checked</h2>", "<ul>"]
        lines += [f"<li>{_html_text(skipped.file)}: {_html_text(skipped.why)}</li>" for skipped in scan.not_read]
        if scan.not_read_count > len(scan.not_read):
            lines.append(f"<li>and {scan.not_read_count - len(scan.not_read)} more</li>")
        lines.append("</ul>")
    if by.count:
        lines.append(f"<p>{_html_text(by.said()[0].upper() + by.said()[1:] + '.')}</p>")
    lines += [f"<footer>{_html_text(NOTE)}</footer>", "</body>", "</html>"]
    return "\n".join(lines)


def _identities(scan: repo_scan.RepoScan) -> dict[int, str]:
    """An identity for each finding, by id(): a SHA-256 of its rule, its file, its level, what it says (its
    message, which names no line) and its place among the findings that are alike in all four.

    What a finding says is in the hash, so a finding whose content a change edits (another command in the same
    hook, a level that rises) is a new one, and the old one is resolved; one that only moves keeps its identity.
    Only the hash goes into a base file: the message itself does not."""
    seen: Counter[tuple[str, str, str, str]] = Counter()
    identities = {}
    for finding in sorted(scan.findings, key=lambda f: (f.file, f.rule, f.line or 0)):
        alike = (finding.rule, finding.file, finding.level, finding.message)
        seen[alike] += 1
        said = "\0".join((*alike, str(seen[alike])))
        identities[id(finding)] = hashlib.sha256(said.encode("utf-8", "backslashreplace")).hexdigest()
    return identities


def _write_base(given: str, scan: repo_scan.RepoScan, identities: dict[int, str]) -> None:
    """Write the base file: every finding of this run, an accepted one too (what the base accepted is the base's)."""
    from . import __version__

    digests = {file: digest for file, _, digest in scan.files}
    rows = sorted(({"id": identities[id(finding)], "rule": finding.rule, "file": finding.file,
                    "sha256": digests.get(finding.file, "")}
                   for finding in scan.findings), key=lambda row: (row["file"], row["rule"], row["id"]))
    text = json.dumps({"version": BASE_VERSION, "tool": f"agent-sentinel {__version__}", "findings": rows},
                      ensure_ascii=True, indent=1) + "\n"
    _write_file(given, text)


def _read_base(given: str) -> dict[str, tuple[str, str, str]]:
    """The identities of a base file, each with its rule, its file and that file's SHA-256. Strict: a file that
    is not exactly what --write-base writes is an error, so that a damaged base is not taken for one without
    findings."""
    shown = printable(given, limit=200)
    try:
        with open(full_path(given), "rb") as handle:
            raw = handle.read(MAX_BASE_BYTES + 1)
    except OSError as exc:
        raise CommandError(f"cannot read the base file {shown}: {exc.strerror or type(exc).__name__}") from exc
    if len(raw) > MAX_BASE_BYTES:
        raise CommandError(f"the base file {shown} is larger than {MAX_BASE_BYTES} bytes")
    try:
        document = jsonutil.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise CommandError(f"the base file {shown} is not strict JSON in UTF-8 (no repeated keys)") from exc
    wrong = CommandError(f"the base file {shown} is not what scan-repo --write-base writes (version {BASE_VERSION})")
    if not isinstance(document, dict) or set(document) != _BASE_KEYS or type(document["version"]) is not int \
            or document["version"] != BASE_VERSION or not isinstance(document["tool"], str) \
            or not isinstance(document["findings"], list) or len(document["findings"]) > MAX_BASE_FINDINGS:
        raise wrong
    found = {}
    for row in document["findings"]:
        if not isinstance(row, dict) or set(row) != _BASE_ENTRY_KEYS \
                or not all(isinstance(value, str) for value in row.values()) \
                or len(row["id"]) != 64 or any(ch not in "0123456789abcdef" for ch in row["id"]) \
                or not _BASE_RULE.fullmatch(row["rule"]) or not _BASE_SHA256.fullmatch(row["sha256"]) \
                or row["id"] in found:
            raise wrong
        found[row["id"]] = (row["rule"], row["file"], row["sha256"])
    return found


@dataclass(frozen=True)
class _Compared:
    """A run beside its base: each finding's status by id(), and the identities only the base has, each with
    its file and rule ("resolved").

    "introduced": the base has no such finding. "changed": it has, but the file it is in is not the file the
    base saw, so what the finding is about may have changed in a way its message does not show (a message
    quotes part of a line at most). "unchanged": it has, and the file is the same, byte for byte. Introduced
    and changed findings count (COUNTED): only a file nobody touched keeps its old findings out of the verdict.
    """

    COUNTED = ("introduced", "changed")
    status: dict[int, str]
    resolved: list[tuple[str, str]]

    @classmethod
    def of(cls, scan: repo_scan.RepoScan, identities: dict[int, str],
           base: dict[str, tuple[str, str, str]]) -> "_Compared":
        digests = {file: digest for file, _, digest in scan.files}
        status = {}
        for finding in scan.findings:
            known = base.get(identities[id(finding)])
            if known is None:
                status[id(finding)] = "introduced"
            else:
                status[id(finding)] = "unchanged" if known[2] == digests.get(finding.file, "") else "changed"
        here = set(identities.values())
        return cls(status, sorted((file, rule) for identity, (rule, file, _) in base.items()
                                  if identity not in here))

    def count(self, scan: repo_scan.RepoScan, status: str) -> int:
        return sum(self.status[id(finding)] == status for finding in scan.findings)

    def as_json(self, scan: repo_scan.RepoScan) -> dict:
        return {
            "introduced": self.count(scan, "introduced"), "changed": self.count(scan, "changed"),
            "unchanged": self.count(scan, "unchanged"),
            "resolved": len(self.resolved),
            "resolved_findings": [{"rule": printable(rule, limit=200), "file": printable(file, limit=500)}
                                  for file, rule in self.resolved[:MAX_FOLDERS_IN_A_NOTE]],
            "statuses": [self.status[id(finding)] for finding in scan.findings],
        }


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
                by: _AcceptedBy, compared: "_Compared | None" = None) -> None:
    kinds = {file: kind for file, kind, _ in scan.files}
    by_file: dict[str, list[repo_scan.Finding]] = {}
    for finding in scan.findings:
        by_file.setdefault(finding.file, []).append(finding)
    for file, findings in by_file.items():
        # A finding is about a file that was read, or about a name in the folder that is no file to read (a link).
        print(f"{file} ({repo_scan.KIND_TEXT[kinds[file]] if file in kinds else 'not read as a file'})")
        for finding in findings:
            mark = finding.level.upper()
            if finding.accepted:
                mark = f"accepted for {finding.accepted_for}, {finding.level}"
            line = f" line {finding.line}" if finding.line is not None else ""
            if compared is not None:
                mark = f"{compared.status[id(finding)]}, {mark}"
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
    if compared is not None:
        print(f"Against the base {printable(args.base, limit=200)}: {compared.count(scan, 'introduced')} introduced, "
              f"{compared.count(scan, 'changed')} in a changed file, {compared.count(scan, 'unchanged')} unchanged, "
              f"{len(compared.resolved)} resolved. Introduced findings and those in a changed file count.")
        for file, rule in compared.resolved[:MAX_FOLDERS_IN_A_NOTE]:
            print(f"  resolved: {printable(rule, limit=200)} in {printable(file, limit=300)}")
    print(f"Risk score: {_risk_said(scan)}." + (" It is of every open finding, not only the introduced ones."
                                                 if compared is not None else ""))
    print(_verdict(verdict, args.fail_on, counted, scan.not_read_count, by, compared is not None))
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


def _verdict(verdict: str, fail_on: str | None, counted: int, not_read: int, by: _AcceptedBy,
             against_base: bool = False) -> str:
    threshold = f"--fail-on {fail_on}" if fail_on else "any finding fails; --fail-on LEVEL sets a level"
    if against_base:
        threshold += "; findings that are introduced or in a changed file only"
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


def _sarif_text(scan: repo_scan.RepoScan, args: argparse.Namespace, verdict: str, by: _AcceptedBy,
                folder: str, code: int) -> str:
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
    return sarif.dumps(document)


def as_json(scan: repo_scan.RepoScan, args: argparse.Namespace, verdict: str, by: _AcceptedBy) -> dict:
    """The run as JSON. "findings" is the one list of findings; an accepted one is in it, marked.

    "accepted_by_own_file" counts the findings a file of the scanned folder accepted: a "passed" with a
    number there holds only by what the repository says about itself.
    """
    return {
        "verdict": verdict,
        "threshold": args.fail_on,
        "threshold_from": "fail-on" if args.fail_on else "default",
        "risk": dict(zip(("score", "label", "advice"), risk_of(scan))),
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
