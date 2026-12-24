"""Advisories of your own, added to the built-in list from a file: for the launch checks, doctor and `advisories`.

The built-in list (advisories.py) is a snapshot of its release and goes stale. This module reads one more list
from `advisories.json` in agent-sentinel's own folder (home.py), so that a package reported the day after a
release can be counted that day, without a lookup on the network: a person writes the file, or has
`agent-sentinel advisories import` make it from OSV records they downloaded (osv.dev, or the OpenSSF
malicious-packages repository, which publish one JSON record an advisory).

    {"format_version": 1, "updated": "2026-12-23",
     "malicious": [{"ecosystem": "pypi", "name": "some-mcp", "first_bad": "2.4.1",
                    "ids": "MAL-2026-0001", "summary": "what it does", "source": "https://..."}],
     "vulnerable": [{"ecosystem": "npm", "name": "other-mcp", "fixed": "1.2.3", "introduced": "1.0.0",
                     "ids": "CVE-2026-0001", "summary": "what is wrong", "source": "https://..."}]}

The entries mean what the rows of advisories.py mean (MALICIOUS and VULNERABLE there), and launch.py matches
them the same way. An entry of "malicious" may give "only", a list of versions (at most MAX_ONLY_VERSIONS):
then exactly those versions count, as for a package that was taken over for a time and has had clean
releases since, and "first_bad" is not needed. What holds for the file:

  * It can only add. No entry of the built-in list is removed or changed by it, and a package it does not
    name is judged as before.
  * It is read strictly. A file that is not exactly this shape is not used at all, and `load()` says why:
    doctor prints that as a warning, so a mistyped file is noticed and not half applied.
  * Its texts are data from somewhere else. Each is cut to a length and made printable before it is kept.
  * Whoever can write agent-sentinel's own folder can add an entry, and so make doctor refuse a server that is
    fine. They could do worse there (the policy is in the same folder); doctor's check of who can write the
    folder covers this file too.

`from_osv` turns OSV records into such a document as far as the two shapes agree, and says what it left out:
a record with no fixed version, a range of git commits, a package of another registry. An entry made from a
record of malware counts every version from the lowest one named, as the built-in list does.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, NamedTuple

from . import advisories, home, jsonutil
from .advisories import NPM, PYPI, Advisory
from .textutil import printable

FILE_NAME = "advisories.json"
FORMAT_VERSION = 1
MAX_FILE_BYTES = 1_048_576
MAX_ENTRIES = 2_000
MAX_NAME_CHARS = 214  # npm's own limit for a package name
MAX_IDS_CHARS = 200
MAX_SUMMARY_CHARS = 400
MAX_SOURCE_CHARS = 300
ECOSYSTEMS = {"npm": NPM, "pypi": PYPI}
_TOP_KEYS = frozenset({"format_version", "updated", "malicious", "vulnerable"})
_MALICIOUS_KEYS = frozenset({"ecosystem", "name", "first_bad", "only", "ids", "summary", "source"})
MAX_ONLY_VERSIONS = 50
_VULNERABLE_KEYS = frozenset({"ecosystem", "name", "fixed", "introduced", "last_affected", "ids", "summary", "source"})
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+!_-]{0,63}")
_NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@/._-]*")
_OSV_ECOSYSTEMS = {"npm": NPM, "pypi": PYPI}
_MALWARE_ID = "MAL-"
_MALWARE_SUMMARY = "malicious code in "
EVERY_VERSION = "0.0.0"  # a `first_bad` that counts every version, as the built-in list writes it


class AdvisoryFileError(ValueError):
    """The file is not in the shape this module reads; the message says where."""


class Loaded(NamedTuple):
    """What the file gave. `path` is None when no folder of agent-sentinel's could be worked out; `present`
    says whether the file is there; `problem` why it was not used (then both lists are empty)."""

    path: str | None
    present: bool = False
    malicious: tuple[Advisory, ...] = ()
    vulnerable: tuple[Advisory, ...] = ()
    updated: str | None = None
    problem: str | None = None

    @property
    def entries(self) -> int:
        return len(self.malicious) + len(self.vulnerable)


def pypi_name(name: str) -> str:
    """A PyPI name as the index compares it (PEP 503), as launch.pypi_name gives it."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _text(entry: dict[str, Any], key: str, limit: int, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise AdvisoryFileError(f"{where}: \"{key}\" must be a text that is not empty")
    return printable(" ".join(value.split()), limit=limit)


def _version(entry: dict[str, Any], key: str, where: str, required: bool = False) -> str | None:
    value = entry.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or _VERSION.fullmatch(value) is None:
        raise AdvisoryFileError(f"{where}: \"{key}\" must be a version such as 1.2.3"
                                + ("" if required else ", or left out"))
    return value


def _entry(entry: Any, malicious: bool, where: str) -> Advisory:
    if not isinstance(entry, dict):
        raise AdvisoryFileError(f"{where} is not an object")
    unknown = sorted(set(entry) - (_MALICIOUS_KEYS if malicious else _VULNERABLE_KEYS))
    if unknown:
        raise AdvisoryFileError(f"{where} has a key this file does not have: {printable(str(unknown[0]), limit=60)}")
    ecosystem = entry.get("ecosystem")
    if not isinstance(ecosystem, str) or ecosystem.lower() not in ECOSYSTEMS:
        raise AdvisoryFileError(f"{where}: \"ecosystem\" must be \"npm\" or \"pypi\"")
    ecosystem = ECOSYSTEMS[ecosystem.lower()]
    name = entry.get("name")
    if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME_CHARS or _NAME.fullmatch(name) is None:
        raise AdvisoryFileError(f"{where}: \"name\" must be a package's name as its registry writes it")
    name = pypi_name(name) if ecosystem == PYPI else name.lower()
    ids = _text(entry, "ids", MAX_IDS_CHARS, where)
    summary = _text(entry, "summary", MAX_SUMMARY_CHARS, where)
    source = _text(entry, "source", MAX_SOURCE_CHARS, where)
    if not source.startswith("https://"):
        raise AdvisoryFileError(f"{where}: \"source\" must be an https address where the advisory can be read")
    if malicious:
        only = entry.get("only")
        if only is not None and (not isinstance(only, list) or not 0 < len(only) <= MAX_ONLY_VERSIONS or not all(
                isinstance(version, str) and _VERSION.fullmatch(version) for version in only)):
            raise AdvisoryFileError(f"{where}: \"only\" must be a list of 1 to {MAX_ONLY_VERSIONS} versions such "
                                    "as 1.2.3, or left out")
        first = _version(entry, "first_bad", where) or (min(only, key=_numbers) if only else EVERY_VERSION)
        return Advisory(ecosystem, name, first, None, ids, summary, source, only=tuple(only or ()))
    return Advisory(ecosystem, name, None, _version(entry, "fixed", where, required=True), ids, summary, source,
                    _version(entry, "introduced", where), _version(entry, "last_affected", where))


def parse(text: str) -> tuple[tuple[Advisory, ...], tuple[Advisory, ...], str]:
    """(malicious, vulnerable, the date it gives) of a file's text; AdvisoryFileError when it is not the shape."""
    try:
        document = jsonutil.loads(text)
    except (ValueError, RecursionError) as problem:
        raise AdvisoryFileError(f"it is not JSON this check reads ({printable(str(problem), limit=120)})") from None
    if not isinstance(document, dict):
        raise AdvisoryFileError("its top level is not an object")
    unknown = sorted(set(document) - _TOP_KEYS)
    if unknown:
        raise AdvisoryFileError(f"it has a key this file does not have: {printable(str(unknown[0]), limit=60)}")
    if document.get("format_version") != FORMAT_VERSION or isinstance(document.get("format_version"), bool):
        raise AdvisoryFileError(f"\"format_version\" must be {FORMAT_VERSION}")
    updated = document.get("updated")
    if not isinstance(updated, str) or _DATE.fullmatch(updated) is None:
        raise AdvisoryFileError("\"updated\" must be the date the list was last changed, as 2026-12-23")
    lists = []
    for key, malicious in (("malicious", True), ("vulnerable", False)):
        listed = document.get(key, [])
        if not isinstance(listed, list):
            raise AdvisoryFileError(f"\"{key}\" must be a list")
        lists.append(tuple(_entry(entry, malicious, f"\"{key}\" entry {number}")
                           for number, entry in enumerate(listed, 1)))
    if len(lists[0]) + len(lists[1]) > MAX_ENTRIES:
        raise AdvisoryFileError(f"it holds more than {MAX_ENTRIES} entries")
    return lists[0], lists[1], updated


def default_path() -> Path | None:
    """Where the file is looked for: in agent-sentinel's own folder; None when that cannot be worked out."""
    try:
        return home.home_folder() / FILE_NAME
    except home.HomeError:
        return None


_CACHE: dict[tuple[str, int, int], Loaded] = {}


def load(path: Path | str | None = None) -> Loaded:
    """The file's entries, or why it gave none. A file that is not there gives none and is no problem. One
    that is there and cannot be used gives none either, with `problem` set: nothing of it is applied."""
    chosen = default_path() if path is None else Path(path)
    if chosen is None:
        return Loaded(None)
    shown = str(chosen)
    try:
        status = os.stat(chosen)
    except FileNotFoundError:
        return Loaded(shown)
    except OSError as problem:
        return Loaded(shown, True, problem=f"it cannot be looked at ({type(problem).__name__})")
    key = (shown, status.st_mtime_ns, status.st_size)
    if key not in _CACHE:
        _CACHE.clear()  # one file a process: an older reading of it is of no use
        _CACHE[key] = _load(chosen, shown, status.st_size)
    return _CACHE[key]


def _load(path: Path, shown: str, size: int) -> Loaded:
    if size > MAX_FILE_BYTES:
        return Loaded(shown, True, problem=f"it is larger than {MAX_FILE_BYTES} bytes")
    try:
        with open(path, "rb") as file:
            data = file.read(MAX_FILE_BYTES + 1)
        text = data.decode("utf-8-sig")
    except OSError as problem:
        return Loaded(shown, True, problem=f"it cannot be read ({type(problem).__name__})")
    except UnicodeDecodeError:
        return Loaded(shown, True, problem="it is not UTF-8 text")
    try:
        malicious, vulnerable, updated = parse(text)
    except AdvisoryFileError as problem:
        return Loaded(shown, True, problem=str(problem))
    # Said with each entry, so that a line of doctor shows where it came from.
    mark = lambda entry: entry._replace(summary=f"{entry.summary} [an entry of your own advisories file]")  # noqa: E731
    return Loaded(shown, True, tuple(map(mark, malicious)), tuple(map(mark, vulnerable)), updated)


def malicious() -> tuple[Advisory, ...]:
    """The built-in entries of malware and the file's, the built-in ones first."""
    return advisories.MALICIOUS + load().malicious


def vulnerable() -> tuple[Advisory, ...]:
    """The built-in entries of vulnerable versions and the file's, the built-in ones first."""
    return advisories.VULNERABLE + load().vulnerable


# ---- from OSV records -------------------------------------------------------------------------------------

def _numbers(version: str) -> tuple[int, ...]:
    """A version as numbers for finding the lowest of a list; one that is no dotted number sorts last."""
    parts = re.findall(r"\d+", version.split("-", 1)[0].split("+", 1)[0])
    return tuple(int(part) for part in parts[:8]) if parts else (10 ** 9,)


def _osv_source(record: dict[str, Any], identity: str) -> str:
    references = record.get("references")
    for wanted in ("ADVISORY", "WEB", "REPORT"):
        for reference in references if isinstance(references, list) else []:
            if isinstance(reference, dict) and reference.get("type") == wanted:
                address = reference.get("url")
                if isinstance(address, str) and address.startswith("https://") and len(address) <= MAX_SOURCE_CHARS:
                    return address
    return f"https://osv.dev/vulnerability/{identity}"


def from_osv(records: list[Any], updated: str) -> tuple[dict[str, Any], list[str]]:
    """A document of this module's shape from OSV records, and a line for each thing that was left out.

    A record is malware when its id or an alias starts with "MAL-", or its summary with "Malicious code in":
    each npm or PyPI package it names becomes an entry that counts every version from the lowest it lists (or
    every version, when a range starts at 0). Any other record gives, for each range of versions with a fix, an
    entry that counts the versions before the fix, from the range's first version when that is not 0.
    """
    found: dict[str, list[dict[str, Any]]] = {"malicious": [], "vulnerable": []}
    notes: list[str] = []
    for number, record in enumerate(records, 1):
        if not isinstance(record, dict) or not isinstance(record.get("id"), str) or not record["id"].strip():
            notes.append(f"record {number} has no id, so it was left out")
            continue
        identity = printable(record["id"].strip(), limit=60)
        aliases = [alias for alias in record.get("aliases") or [] if isinstance(alias, str)][:6]
        ids = ", ".join([identity, *(printable(alias, limit=60) for alias in aliases)])[:MAX_IDS_CHARS]
        summary = record.get("summary") if isinstance(record.get("summary"), str) else ""
        details = record.get("details") if isinstance(record.get("details"), str) else ""
        said = " ".join((summary or details or "no summary in the record").split())[:MAX_SUMMARY_CHARS]
        malware = (identity.startswith(_MALWARE_ID) or any(alias.startswith(_MALWARE_ID) for alias in aliases)
                   or summary.lower().startswith(_MALWARE_SUMMARY))
        source = _osv_source(record, identity)
        affected = record.get("affected")
        kept = 0
        for item in affected if isinstance(affected, list) else []:
            package = item.get("package") if isinstance(item, dict) else None
            ecosystem = package.get("ecosystem") if isinstance(package, dict) else None
            name = package.get("name") if isinstance(package, dict) else None
            if not isinstance(ecosystem, str) or ecosystem.lower() not in _OSV_ECOSYSTEMS:
                notes.append(f"{identity}: a package of {printable(str(ecosystem), limit=40)}, which is neither npm "
                             "nor PyPI, was left out")
                continue
            if not isinstance(name, str) or _NAME.fullmatch(name) is None or len(name) > MAX_NAME_CHARS:
                notes.append(f"{identity}: a package whose name could not be read was left out")
                continue
            base = {"ecosystem": ecosystem.lower(), "name": name, "ids": ids, "summary": said, "source": source}
            ranges = [entry for entry in item.get("ranges") or [] if isinstance(entry, dict)]
            if malware:
                versions = [version for version in item.get("versions") or []
                            if isinstance(version, str) and _VERSION.fullmatch(version)]
                from_zero = any(isinstance(event, dict) and event.get("introduced") == "0"
                                for entry in ranges for event in entry.get("events") or [])
                first = EVERY_VERSION if from_zero or not versions else min(versions, key=_numbers)
                found["malicious"].append({**base, "first_bad": first})
                kept += 1
                continue
            for entry in ranges:
                if entry.get("type") not in ("ECOSYSTEM", "SEMVER"):
                    notes.append(f"{identity}: a range of {printable(str(entry.get('type')), limit=20)} for {name} "
                                 "was left out: only version ranges are read")
                    continue
                introduced: str | None = None
                for event in entry.get("events") or []:
                    if not isinstance(event, dict):
                        continue
                    if isinstance(event.get("introduced"), str):
                        introduced = event["introduced"]
                    fixed = event.get("fixed")
                    if isinstance(fixed, str) and _VERSION.fullmatch(fixed):
                        made = {**base, "fixed": fixed}
                        if introduced not in (None, "0") and _VERSION.fullmatch(introduced or ""):
                            made["introduced"] = introduced
                        found["vulnerable"].append(made)
                        kept += 1
                        introduced = None
                if introduced is not None:
                    notes.append(f"{identity}: the versions of {name} from {printable(introduced, limit=40)} on "
                                 "have no fixed version in the record, so they were left out: an entry needs the "
                                 "version to update to")
        if not kept and not any(note.startswith(identity + ":") for note in notes):
            notes.append(f"{identity} names no npm or PyPI package with versions, so it was left out")
    return {"format_version": FORMAT_VERSION, "updated": updated, **found}, notes
