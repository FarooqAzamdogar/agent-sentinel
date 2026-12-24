"""`agent-sentinel advisories`: your own additions to the built-in list of package advisories.

    agent-sentinel advisories check [FILE]
    agent-sentinel advisories import OSV.json [OSV.json ...] --out FILE [--updated DATE]

The list of known-bad MCP packages built into a release is dated and goes stale (advisories.py). A file named
advisories.json in agent-sentinel's own folder adds entries to it, for doctor, inspect, clients, wrap, the
proxy's launch check and scan-repo alike (advisory_file.py). It can only add: nothing of the built-in list is
removed by it. Nothing here looks anything up on the network.

    check   say what the built-in list and the file hold: the date of each, the number of entries, and each
            entry of the file on a line. FILE defaults to advisories.json in agent-sentinel's folder. Exit code
            0 when the file is in order or not there, 1 when it is there and cannot be used: a file that is
            not exactly the shape is not applied in part, it is not applied at all.
    import  make such a file from OSV records you downloaded (osv.dev, or the OpenSSF malicious-packages
            repository: one JSON record an advisory, a list of them, or the answer of OSV's query API). Each
            record that names an npm or PyPI package becomes an entry; what the two shapes do not share is
            said and left out (a record with no fixed version, a range of git commits, another registry).
            --out must be a file that does not exist yet. Read what it wrote before you put it in place:
            an entry made from a record of malware counts every version from the lowest one the record names.

To use a file, put it in agent-sentinel's folder as advisories.json (`check` prints where that is), then run
`agent-sentinel doctor`: its line on the advisories says how many entries your file adds.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os

from . import advisories, advisory_file, jsonutil, stderr_lines
from .cli_common import (EXIT_FAIL, EXIT_OK, CommandError, add_format_option, decode_utf8, full_path, json_document,
                         read_input)
from .textutil import printable

HELP = "check your own additions to the advisory list, or make them from OSV records"
DESCRIPTION = (
    "Check the file that adds entries of your own to the built-in list of known-bad MCP packages (advisories.json "
    "in agent-sentinel's folder), or make such a file from OSV records you downloaded. The file can only add "
    "entries, and nothing is looked up on the network."
)
EPILOG = """\
exit codes:
  0  check: the file is in order, or there is none. import: the file was written
  1  check: the file is there and cannot be used, so none of it is applied
  2  a file could not be read or written, or the options are wrong

examples:
  agent-sentinel advisories check
  agent-sentinel advisories import MAL-2026-21771.json --out advisories.json
"""
ACTIONS = ("check", "import")
MAX_RECORDS = 5_000


def add_arguments(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="advisories_action", required=True, metavar="{" + ",".join(ACTIONS) + "}")
    check = actions.add_parser("check", help="say what the built-in list and your own file hold",
                               description="Say what the built-in list and your own file hold.")
    check.add_argument("file", nargs="?", default=None, metavar="FILE",
                       help="the file to check (default: advisories.json in agent-sentinel's folder)")
    add_format_option(check)
    made = actions.add_parser("import", help="make a file of your own from OSV records",
                              description="Make a file of your own from OSV records you downloaded.")
    made.add_argument("records", nargs="+", metavar="OSV.json", help="a file of one OSV record, or of several")
    made.add_argument("--out", required=True, metavar="FILE", help="the file to write; it must not exist yet")
    made.add_argument("--updated", default=None, metavar="DATE",
                      help="the date to write as the list's own, as 2026-12-23 (default: today)")


def _line(entry: advisories.Advisory, malware: bool) -> str:
    if malware:
        versions = (f"only {', '.join(entry.only)}" if entry.only else
                    "every version" if entry.first_bad == advisory_file.EVERY_VERSION
                    else f"from {entry.first_bad} on")
        return f"  [malware]    {entry.ecosystem} {entry.name}: {versions} ({entry.ids})"
    since = f"from {entry.introduced} " if entry.introduced else ""
    until = f"to {entry.last_affected}, " if entry.last_affected else ""
    return f"  [vulnerable] {entry.ecosystem} {entry.name}: {since}{until}fixed in {entry.fixed} ({entry.ids})"


def _check(args: argparse.Namespace) -> int:
    loaded = advisory_file.load(full_path(args.file) if args.file else None)
    built_in = len(advisories.MALICIOUS) + len(advisories.VULNERABLE)
    code = EXIT_FAIL if loaded.problem else EXIT_OK
    if args.format == "json":
        print(json_document({
            "built_in": {"entries": built_in, "last_updated": advisories.LAST_UPDATED},
            "file": None if loaded.path is None else {
                "path": printable(loaded.path, limit=500), "present": loaded.present, "problem": loaded.problem,
                "updated": loaded.updated,
                "malicious": [entry._asdict() for entry in loaded.malicious],
                "vulnerable": [entry._asdict() for entry in loaded.vulnerable]},
        }))
        return code
    print(f"Built-in list: {built_in} entries, last updated {advisories.LAST_UPDATED}.")
    if loaded.path is None:
        print("Your own file: agent-sentinel's folder cannot be worked out (set AGENT_SENTINEL_HOME), so none is read.")
        return code
    where = printable(loaded.path, limit=500)
    if not loaded.present:
        print(f"Your own file: none at {where}. Only the built-in list is used.")
    elif loaded.problem:
        print(f"Your own file: {where} cannot be used: {loaded.problem}. None of it is applied, and only the "
              "built-in list is used.")
    else:
        print(f"Your own file: {where}, dated {loaded.updated}, adds {loaded.entries} "
              f"entr{'y' if loaded.entries == 1 else 'ies'}.")
        for entry in loaded.malicious:
            print(_line(entry, True))
        for entry in loaded.vulnerable:
            print(_line(entry, False))
    return code


def _records(path: str) -> list[object]:
    """The OSV records of one file: the record it is, the list it is, or the "vulns" of a query answer."""
    try:
        document = jsonutil.loads(decode_utf8(read_input(path), path))
    except (ValueError, RecursionError) as problem:
        raise CommandError(f"{path} is not JSON this command reads ({printable(str(problem), limit=120)})") from None
    if isinstance(document, dict) and isinstance(document.get("vulns"), list):
        return list(document["vulns"])
    return list(document) if isinstance(document, list) else [document]


def _import(args: argparse.Namespace) -> int:
    out = full_path(args.out)
    if os.path.lexists(out):
        raise CommandError(f"{out} already exists; give --out a new file name")
    updated = args.updated or datetime.date.today().isoformat()
    records: list[object] = []
    for path in args.records:
        records += _records(path)
        if len(records) > MAX_RECORDS:
            raise CommandError(f"more than {MAX_RECORDS} records were given; import them in parts")
    document, notes = advisory_file.from_osv(records, updated)
    text = json.dumps(document, ensure_ascii=True, indent=2) + "\n"
    try:
        malicious, vulnerable, _ = advisory_file.parse(text)  # what is written must be a file `check` accepts
    except advisory_file.AdvisoryFileError as problem:
        raise CommandError(f"the records do not make a file this command can write: {problem}") from None
    try:
        with open(out, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except OSError as exc:
        raise CommandError(f"cannot write {printable(args.out, limit=200)}: "
                           f"{exc.strerror or type(exc).__name__}") from exc
    print(f"Read {len(records)} record(s): {len(malicious)} entr{'y' if len(malicious) == 1 else 'ies'} of malware and "
          f"{len(vulnerable)} of vulnerable versions.")
    for entry in malicious:
        print(_line(entry, True))
    for entry in vulnerable:
        print(_line(entry, False))
    for note in notes:
        print(f"  left out: {printable(note, limit=300)}")
    stderr_lines.say(f"agent-sentinel: wrote {printable(out, limit=500)}")
    where = advisory_file.default_path()
    if where is not None:
        print(f"Read it, then put it in place as {printable(str(where), limit=500)} and run agent-sentinel doctor.")
    return EXIT_OK


def run(args: argparse.Namespace) -> int:
    return _check(args) if args.advisories_action == "check" else _import(args)
