"""Pins: what each tool, prompt and resource template looked like when it was first seen.

A server can show a harmless definition until the user trusts it and then
change it (a "rug pull"). The proxy pins each definition the first time it is
listed (trust on first use); a later listing whose fingerprint differs is
"changed", and the proxy removes that entry and refuses to use it for as long
as it runs. The server's instructions are pinned the same way.

What is pinned is what a model or a person reads. `_meta` is left out: servers
put counters and timestamps there, and an entry that "changed" on every
listing would be removed for nothing.

    tools              name, title, description, inputSchema, outputSchema, annotations, icons, execution
    prompts            name, title, description, arguments, icons
    resourceTemplates  name, title, description, uriTemplate, mimeType, annotations, icons
    instructions       the text of the server's instructions (initialize or server/discover)

A member is pinned only if the entry has it (so `execution` only for a tool
that has one). Icons are pinned as the proxy forwards them, after unsafe ones
were dropped (mcp_protocol.clean_icons).

The pins file, version 2
------------------------
With a file, pins survive restarts. It is JSON, written whole and atomically
(shown here on several lines; see "What is written" for how it is written):

    {
      "version": 2,
      "tools": {
        "read_file": {
          "sha256": "<64 lowercase hex: the fingerprint of the definition>",
          "first_seen": "2026-11-19T12:00:00Z",
          "definition": {"name": "read_file", "description": "Read a file", "inputSchema": {...}}
        },
        "old_tool": {"sha256_v1": "<64 lowercase hex>"}
      },
      "prompts": {"summarize": {"sha256": "...", "first_seen": "...", "definition": {...}}},
      "resourceTemplates": {"notes": {"sha256": "...", "first_seen": "...", "definition": {...}}},
      "instructions": {"sha256": "...", "first_seen": "...", "definition": {"instructions": "Use read_file ..."}}
    }

* Each section maps a name (1 to 256 characters) to one pin; "instructions"
  is a single pin, absent until the server has sent instructions.
* "definition" holds exactly the pinned members of the entry, as the server
  sent them. It is left out when it is larger than MAX_DEFINITION_CHARS, when
  it is nested deeper than MAX_DEFINITION_DEPTH, when the file's own strict
  reader would refuse it (a number JSON cannot hold), or when the stored
  definitions already add up to MAX_STORED_DEFINITION_CHARS; the fingerprint
  is always kept. For instructions it is {"instructions": text}.
* The fingerprint is the SHA-256 of the definition written as canonical JSON
  (keys sorted, no spaces, ASCII only; see `fingerprint`). The loader checks
  that a stored definition has the fingerprint stored with it, so a person
  shown a definition is shown what is compared.
* "sha256_v1" (tools only, and alone in its pin) is a tool pinned by a
  version 1 file and not listed since the upgrade. Its fingerprint covers the
  members version 1 pinned (TOOL_FIELDS_V1), and its definition is unknown.
* "first_seen" is when the definition was pinned, in UTC. For a tool carried
  over from version 1 it is when the version 2 pin replaced the old one.

Version 1 files, {"version": 1, "tools": {"read_file": "<64 hex>"}}, are
still read. The first time such a tool is listed, its fingerprint over the
version 1 members is compared with the stored one. Only if they match is the
tool pinned anew with every version 2 member; otherwise it changed, and it is
removed like any changed tool. So the upgrade gives a changed tool no free
pass. The file is written back as version 2.

The loader is strict: an unknown version, section or member, a repeated key,
a malformed fingerprint or a definition that does not match its fingerprint
is an error. Keep a pins file where the agent's tools cannot write: anything
that can edit it can make a changed definition look pinned.

What is written
---------------
A proxy that cannot read its pins file does not start, and the only way on
is to delete the file, which trusts every definition afresh. So the writer
never writes a file its own reader would refuse (file_bytes):

* The file is one line of JSON without spaces. 0.6.0 indented it, and an
  indented definition grows with its nesting: 7 MB of definitions nested 60
  deep were 90 MB on disk. Both forms read the same. What a definition takes
  in the file is now its canonical JSON, at any nesting, so the limits on
  definitions are limits on the file too.
* The pins of the three lists may take MAX_PINNED_BYTES of the file. A pin
  that would not fit is kept as a fingerprint alone; a new entry for which
  not even that fits is not pinned: `check_item` answers FULL, as for a
  list that holds MAX_PINS_PER_LIST pins, and the proxy removes the entry.
  The rest of MAX_FILE_BYTES is room for the instructions' pin and the
  server's, each of which has a bound of its own.
* Before a file is replaced, the bytes that are about to be written are
  read with the reader itself, and their nesting is held to MAX_FILE_DEPTH.
  If the reader refuses them, PinsFileNotWritten (an OSError) is raised and
  the file that is there stays as it was.

A stored definition that 0.6.0 wrote at a greater depth is read as a pin
without one, which is how this version writes it back.

Several writers
---------------
Two proxies of one server (two windows of one client) and the pins command
write the same file. Each reads it, changes what it read and writes it
whole, so all of that happens under one lock (pins_lock; the empty file
"<pins file>.lock" beside it): otherwise the writer that came second would
write the file as it was before the first wrote, and the first one's pins
would count as new at the next start. The same lock covers the pending file.
A writer that cannot have the lock within LOCK_SECONDS writes nothing and
raises OSError.

Changes waiting
---------------
When a pinned entry changes, the proxy keeps the definition it was sent in a
second file beside the pins file, "<pins file>.pending" (pending_path), in
the same format and under the same limits. (A new definition the scanner
removes never gets as far as its pin, so it is not kept: accepting it would
not let it through.) Nothing reads the file automatically: it is for the
operator, who looks at the change with `agent-sentinel pins diff` and, on a
terminal, accepts it with `agent-sentinel pins accept` (cli_pins.py), which
scans it again. The changed entry stays removed until the proxy restarts.

A running proxy writes the pins file whole when it pins something new. It
writes the file as it is on disk plus what it pinned since its last write,
so a pin that `pins accept` or `pins forget` changed meanwhile is not put back.

New entries (proxy --new-entries withhold, opt-in)
-------------------------------------------------
By default an entry seen for the first time is pinned and let through (trust
on first use), at any listing. A server can then add a tool long after the
user looked at its list (a rug pull by addition). With `withhold_new`, an
entry seen for the first time once the list's baseline is written is not
pinned: check_item answers WITHHELD, its definition waits in the pending
file like a changed one, and the proxy removes it until `pins accept` makes
it a pin and the proxy restarts. The baseline of a list is written:

* when the pins file read at startup already holds a pin of any list, or of
  the instructions: the server was listed by an earlier run, so every list
  of it has its baseline, an empty one included;
* otherwise, once this run has seen that list to its end (close_baseline:
  a reply without a nextCursor). Until then its entries are pinned as
  before, so the first listing, every page of it, builds the baseline.

The server itself (proxy --pin-server, opt-in)
----------------------------------------------
A server's code can change behind tool definitions that stay the same. With
--pin-server the proxy also pins the server, in an optional "server"
section of the same file:

    "server": {
      "first_seen": "2026-11-20T12:00:00Z",
      "launch": {"executable": "C:\\\\nodejs\\\\npx.cmd", "package": "npx mcp-remote@0.1.16",
                 "script": null, "script_sha256": null, "command_sha256": "<64 hex>"},
      "info": {"name": "mcp-remote", "version": "0.1.16"}
    }

* "launch" (launch.LAUNCH_FIELDS) is taken before the server starts: the
  program found for the command, the package a runner (npx, uvx, ...) runs
  as written (a credential in its address masked), the local script it
  starts with that file's SHA-256 (or the program file itself, when it is
  no interpreter), and the SHA-256 of the whole command line, its secrets
  masked (launch.command_sha256), so that any other change of the launch is
  a change too. Each may be null. A script with a null SHA-256 could not be
  hashed: the proxy says so at every start (launch.unhashed_code).
* "info" is the name and version of the serverInfo the server sends in its
  handshake; absent until it has answered once. A value longer than
  MAX_SERVER_INFO_CHARS is kept as "sha256:<64 hex>" of it.
* A pin written before the command line was pinned has no
  "command_sha256". It is still read: the launch is compared by its other
  members (launch_changes), and the pin is then completed with what is seen.

A launch that differs from its pin makes the proxy refuse to start (or, with
--on-server-change quarantine, start with every tool, prompt and template
quarantined); serverInfo that differs refuses the handshake (or quarantines).
The new identity waits in the pending file's "server" section for `pins
diff --server` and `pins accept --server`. An agent-sentinel older than 0.6
refuses a pins file with this section (it does not know it), which fails closed.

One format for both uses
------------------------
The "server" section is an optional part of version 2: the version number
stays 2, a file without the section reads as before, and a version 1 file
(which has neither definitions nor a server pin) is written back as version
2, with the section once --pin-server pins the server.

The proxy also reads the stored tool definitions at startup (definitions):
the annotations of each pinned tool give it its flow labels before any list
has shown it, and the pinned uriTemplate of a quarantined resource template
is refused as well as the one listed now. A tool whose definition was not
kept (too large, or carried over from version 1) seeds no labels. A server
quarantined for differing from its own pin still seeds them, from the
definitions pinned while it was trusted, but none of its tools can be
called, so they decide nothing.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from . import jsonutil
from .filelock import (
    MAX_LOCK_PAUSE_SECONDS, NotARegularFile, lock_file, read_regular_file, replace_file, unlock_file,
)
from .textutil import printable

PINS_VERSION = 2

# What version 1 (agent-sentinel 0.4) pinned of a tool.
TOOL_FIELDS_V1 = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
# What is pinned of an entry of each list, by the result member that holds the list.
PINNED_FIELDS = {
    "tools": TOOL_FIELDS_V1 + ("icons", "execution"),
    "prompts": ("name", "title", "description", "arguments", "icons"),
    "resourceTemplates": ("name", "title", "description", "uriTemplate", "mimeType", "annotations", "icons"),
}
PINNED_LISTS = tuple(PINNED_FIELDS)
INSTRUCTIONS = "instructions"
SERVER = "server"
# What the "server" section pins (see "The server itself"), and how long one value may be.
LAUNCH_FIELDS = ("executable", "package", "script", "script_sha256", "command_sha256")
INFO_FIELDS = ("name", "version")
MAX_SERVER_VALUE_CHARS = 4096
MAX_SERVER_INFO_CHARS = 256
_HASHED = "sha256:"  # in front of the SHA-256 that stands for a value too long to keep
# How the pins command names each section (agent-sentinel pins ... --kind WORD).
KIND_WORDS = {"tools": "tool", "prompts": "prompt", "resourceTemplates": "template", INSTRUCTIONS: INSTRUCTIONS}

# Limits. Pinned text comes from the server, so everything kept is bounded.
MAX_PINS_PER_LIST = 10_000
MAX_NAME_CHARS = 256
MAX_DEFINITION_CHARS = 64 * 1024  # one stored definition, as canonical JSON
MAX_STORED_DEFINITION_CHARS = 8 * 1024 * 1024  # all stored definitions together
# How deep a stored definition may nest: objects and arrays inside one another, the definition itself
# counted. Far deeper than any real schema, and far less than any Python's JSON reader follows: 3.10 and
# 3.11 give up at about 1,000 and later ones at a few thousand, so that without a bound of its own a file
# written under one Python could be refused under another.
MAX_DEFINITION_DEPTH = 200
MAX_FILE_BYTES = 64 * 1024 * 1024
# The deepest a file written here nests: the file, a section and a pin around a definition.
MAX_FILE_DEPTH = MAX_DEFINITION_DEPTH + 3
# What the pins of the three lists may take of a file, in bytes as written (pinned_bytes). The megabyte left
# of MAX_FILE_BYTES is room for what has a bound of its own: the instructions' pin (one definition) and
# the server's pin (LAUNCH_FIELDS and INFO_FIELDS, each value of a bounded length).
MAX_PINNED_BYTES = MAX_FILE_BYTES - 1024 * 1024
MAX_FIRST_SEEN_CHARS = 64
# How long a writer waits for another one to be done with the pins file before it gives up (pins_lock).
LOCK_SECONDS = 5.0
# How long a process that let the pins lock go waits before it takes the same lock again (pins_lock): a writer
# waiting for it looks again at least every MAX_LOCK_PAUSE_SECONDS, so it has its turn in that time. Without
# the wait, a writer that saved again and again took the lock back at once, and a waiting one missed every
# moment it was free until LOCK_SECONDS had passed.
LOCK_TURN_SECONDS = 3 * MAX_LOCK_PAUSE_SECONDS

# What `check` answers.
SAME = "same"
CHANGED = "changed"
NEW = "new"  # first seen, and now pinned
FULL = "full"  # first seen, but too many are pinned to remember another
WITHHELD = "withheld"  # first seen after the pins were written, and held back (withhold_new; see "New entries")

_SHA256 = re.compile(r"[0-9a-f]{64}")
_PIN_KEYS = ("sha256", "sha256_v1", "first_seen", "definition")


class PinsFileError(ValueError):
    """A pins file that cannot be used. The message names the file and the problem, never pinned text."""


class PinsFileNotWritten(OSError):
    """A pins file that was not written, because its own reader would refuse it. The file there is as it was.

    An OSError, like every other reason a pins file cannot be written: whoever
    saves pins already handles those (the proxy reports it and keeps the pins
    in memory; with --pin-server it does not start). The message says what
    the reader would refuse, never pinned text.
    """


@dataclass(frozen=True)
class Pin:
    """One pin: an entry of a section of the pins file (see the module docstring).

    sha256:     the fingerprint of the definition; None only for a pin carried over from version 1.
    sha256_v1:  for that carried-over pin: the fingerprint over TOOL_FIELDS_V1.
    first_seen: when it was pinned, as "2026-11-19T12:00:00Z".
    definition: the pinned members, when small enough to keep.
    """

    sha256: str | None = None
    sha256_v1: str | None = None
    first_seen: str | None = None
    definition: dict[str, Any] | None = None


@dataclass(frozen=True)
class ServerPin:
    """The server itself, pinned with proxy --pin-server (see "The server itself").

    launch:     LAUNCH_FIELDS -> value or None.
    info:       INFO_FIELDS -> value or None, once the server has answered a handshake; None before.
    first_seen: when it was pinned.
    """

    launch: dict[str, str | None]
    info: dict[str, str | None] | None = None
    first_seen: str | None = None


def server_info_value(value: Any) -> str | None:
    """A serverInfo name or version as the pin keeps it: text as it is, a long one as its SHA-256, else None."""
    return _kept_value(value, MAX_SERVER_INFO_CHARS)


def _kept_value(value: Any, longest: int) -> str | None:
    """A value of the "server" section as the file keeps it: text of at most `longest` characters as it is, a
    longer one as "sha256:<64 hex>" of it, anything else None. What the loader reads back is never longer."""
    if not isinstance(value, str):
        return None
    if len(value) <= longest:
        return value
    return _HASHED + hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def _kept_launch(launch: dict[str, str | None]) -> dict[str, str | None]:
    """A launch as the file keeps it: every member of LAUNCH_FIELDS, each of a length the loader reads back."""
    return {name: _kept_value(launch.get(name), MAX_SERVER_VALUE_CHARS) for name in LAUNCH_FIELDS}


def _kept_info(info: dict[str, str | None]) -> dict[str, str | None]:
    return {name: server_info_value(info.get(name)) for name in INFO_FIELDS}


def server_changes(pinned: dict[str, str | None] | None, seen: dict[str, str | None] | None) -> list[str]:
    """The fields of a launch or an info that differ; paths are compared as the system compares them."""
    if pinned is None or seen is None:
        return [] if pinned is seen else ["(all)"]
    changed = []
    for name in sorted(set(pinned) | set(seen)):
        old, new = pinned.get(name), seen.get(name)
        if name in ("executable", "script") and isinstance(old, str) and isinstance(new, str):
            old, new = os.path.normcase(old), os.path.normcase(new)
        if old != new:
            changed.append(name)
    return changed


def launch_changes(pinned: dict[str, str | None], seen: dict[str, str | None],
                   masked: Callable[[str], str] | None = None) -> list[str]:
    """The members of a launch that differ from its pin (server_changes), for a pin of any age.

    A pin written before the command line was pinned has no
    "command_sha256". For such a pin the command line is not compared; a
    package pinned as it was written matches the same text with its
    credentials masked (`masked`, launch.masked: what is pinned now); and a
    script pinned without a SHA-256 matches once one can be taken (a folder
    is hashed now). ToolPins.check_server_launch then completes the pin. A
    pin with a "command_sha256" is compared member by member.
    """
    changed = server_changes(pinned, seen)
    if pinned.get("command_sha256") is not None:
        return changed
    passed = {"command_sha256"}
    package = pinned.get("package")
    if isinstance(package, str) and masked is not None and masked(package) == seen.get("package"):
        passed.add("package")
    if pinned.get("script_sha256") is None and pinned.get("script") is not None:
        passed.add("script_sha256")
    return [name for name in changed if name not in passed]


@dataclass
class PinsFile:
    """What a pins file holds: one section per list (PINNED_LISTS), each name -> Pin, and the instructions' pin.

    `server`: the server's own pin (proxy --pin-server), or None.
    """

    lists: dict[str, dict[str, Pin]] = field(default_factory=lambda: {kind: {} for kind in PINNED_LISTS})
    instructions: Pin | None = None
    version: int = PINS_VERSION  # the version the file had when it was read
    server: ServerPin | None = None


# ---- fingerprints -----------------------------------------------------------------------

def definition_of(kind: str, item: dict[str, Any]) -> dict[str, Any]:
    """The members of a list entry that are pinned (PINNED_FIELDS[kind]), those it has."""
    return {name: item[name] for name in PINNED_FIELDS[kind] if name in item}


def canonical_json(definition: dict[str, Any]) -> str:
    """A definition as the one text its fingerprint is taken of: keys sorted, no spaces, ASCII only."""
    return json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def fingerprint(definition: dict[str, Any]) -> str:
    """The SHA-256, in lowercase hex, of a definition's canonical JSON."""
    return _sha256(canonical_json(definition))


def _sha256(canonical: str) -> str:
    """The fingerprint of a definition, from its canonical JSON."""
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def v1_fingerprint(tool: dict[str, Any]) -> str:
    """A tool's fingerprint as version 1 took it: over TOOL_FIELDS_V1 only."""
    return fingerprint({name: tool[name] for name in TOOL_FIELDS_V1 if name in tool})


# A run of characters that are not brackets: what is left of JSON text without its strings and these is its shape.
_NOT_A_BRACKET = re.compile(r"[^\[\]{}]+")


def nests_deeper(text: str, most: int) -> bool:
    """Whether JSON text nests more than `most` deep: has more objects and arrays open at once than that.

    Read from the text itself, never walked through the Python objects, so
    it adds no recursion of its own and answers the same under every Python.
    A bracket inside a string is text, not nesting. Once the escaped
    backslashes and then the escaped quotes are gone, every quote left
    begins or ends a string, so the text between them alternates outside
    and inside strings: found with plain string operations, which keeps a
    file of tens of megabytes to a second or two where a pattern for JSON
    strings took ten. A text with no more than `most` opening brackets in
    all cannot be that deep, which is the usual case and costs two counts.
    """
    if text.count("[") + text.count("{") <= most:
        return False
    outside_strings = text.replace("\\\\", "").replace('\\"', "").split('"')[0::2]
    depth = 0
    for bracket in _NOT_A_BRACKET.sub("", "".join(outside_strings)):
        if bracket in "[{":
            depth += 1
            if depth > most:
                return True
        else:
            depth -= 1
    return False


# ---- reading and writing the file --------------------------------------------------------

def read_pins_file(path: str | Path) -> PinsFile:
    """Read a pins file of version 1 or 2. Raises PinsFileError (or OSError if it cannot be read)."""
    path = Path(path)
    try:
        return pins_in(pins_file_bytes(path))
    except PinsFileError as exc:
        raise PinsFileError(f"{path}: {exc}") from exc


def pins_file_bytes(path: str | Path) -> bytes:
    """The bytes of a pins file, or of the file of changes that wait beside one, for pins_in to read.

    PinsFileError, which names no file, for anything but a regular file (a
    named pipe there would be waited for, a device read without end) and
    for a file larger than MAX_FILE_BYTES, of which no more is read than
    shows that it is. OSError if the file cannot be read.
    """
    try:
        data = read_regular_file(path, MAX_FILE_BYTES)
    except NotARegularFile:
        raise PinsFileError("the pins file is not a regular file") from None
    if len(data) > MAX_FILE_BYTES:
        raise PinsFileError(f"the pins file is larger than {MAX_FILE_BYTES} bytes")
    return data


def pins_in(data: bytes) -> PinsFile:
    """What the bytes of a pins file hold. PinsFileError, which says what is wrong with them and names no file.

    The one reader: read_pins_file reads a file with it, and file_bytes
    reads with it what is about to be written.
    """
    if len(data) > MAX_FILE_BYTES:
        raise PinsFileError(f"the pins file is larger than {MAX_FILE_BYTES} bytes")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PinsFileError("the pins file is not UTF-8 text") from exc
    try:
        document = jsonutil.loads(text)
    except (ValueError, RecursionError) as exc:
        raise PinsFileError(f"the pins file is not valid JSON ({exc})") from exc
    return _pins_from(document)


def write_pins_file(path: str | Path, pins: PinsFile) -> None:
    """Write a pins file as version 2, atomically: a crash cannot leave half a file. Raises OSError.

    Never a file read_pins_file would refuse: then PinsFileNotWritten (an
    OSError) is raised, and the file that is there stays as it was (see
    file_bytes). Whoever writes back what it read from the file holds
    pins_lock from the read to the write.
    """
    replace_file(path, file_bytes(pins))


def file_bytes(pins: PinsFile) -> bytes:
    """A pins file as it is written: version 2, one line of JSON without spaces, ASCII only.

    ASCII, so that it is safe to look at in a terminal; without spaces, so
    that a definition takes the bytes of its canonical JSON however deeply
    it nests (see "What is written" in the module docstring).

    PinsFileNotWritten when read_pins_file would refuse these bytes. That is
    found out by reading them with the reader itself, so every check the
    reader makes is made here first: the size, strict JSON, the names, each
    stored definition against its fingerprint. The nesting is held to
    MAX_FILE_DEPTH as well, a bound of this module's own, because how deep a
    reader follows differs from one Python to the next.
    """
    try:
        text = _compact(pins_document(pins))
    except (TypeError, ValueError, RecursionError):
        raise PinsFileNotWritten("the pins file was not written: a definition in it cannot be written as JSON (it "
                                 "holds itself, or is nested too deeply)") from None
    data = (text + "\n").encode("ascii")
    try:
        if len(data) <= MAX_FILE_BYTES and nests_deeper(text, MAX_FILE_DEPTH):
            raise PinsFileError(f"it is nested more than {MAX_FILE_DEPTH} deep")
        pins_in(data)
    except PinsFileError as exc:
        raise PinsFileNotWritten(f"the pins file was not written, because it could not be read back: {exc}") from None
    return data


def _compact(value: Any) -> str:
    """A value as the JSON a pins file is written in: no spaces, ASCII only."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def pinned_bytes(pins: PinsFile) -> int:
    """The bytes the pins of the three lists take in the file as it is written (for MAX_PINNED_BYTES)."""
    return sum(_pin_bytes(name, pin) for section in pins.lists.values() for name, pin in section.items())


def _pin_bytes(name: str, pin: Pin) -> int:
    """The bytes one pin of a list takes in the file as it is written: its name, the pin, and a comma."""
    return len(_compact({name: _pin_document(pin)})) - 1  # without the two braces, with the comma


def pins_document(pins: PinsFile) -> dict[str, Any]:
    """The JSON form of a PinsFile, version 2."""
    document: dict[str, Any] = {"version": PINS_VERSION}
    for kind in PINNED_LISTS:
        document[kind] = {name: _pin_document(pin) for name, pin in pins.lists[kind].items()}
    if pins.instructions is not None:
        document[INSTRUCTIONS] = _pin_document(pins.instructions)
    if pins.server is not None:
        document[SERVER] = _server_document(pins.server)
    return document


def _server_document(pin: ServerPin) -> dict[str, Any]:
    document: dict[str, Any] = {}
    if pin.first_seen is not None:
        document["first_seen"] = pin.first_seen
    document["launch"] = {name: pin.launch.get(name) for name in LAUNCH_FIELDS}
    if pin.info is not None:
        document["info"] = {name: pin.info.get(name) for name in INFO_FIELDS}
    return document


def _pin_document(pin: Pin) -> dict[str, Any]:
    if pin.sha256_v1 is not None:
        return {"sha256_v1": pin.sha256_v1}
    document: dict[str, Any] = {"sha256": pin.sha256}
    if pin.first_seen is not None:
        document["first_seen"] = pin.first_seen
    if pin.definition is not None:
        document["definition"] = pin.definition
    return document


def _pins_from(data: Any) -> PinsFile:
    if not isinstance(data, dict) or "version" not in data:
        raise PinsFileError("not a pins file: expected a JSON object with a \"version\"")
    version = data["version"]
    if type(version) is int and version == 1:  # type(), not isinstance(): true and 1.0 are not versions
        return _pins_from_version_1(data)
    if type(version) is int and version == PINS_VERSION:
        return _pins_from_version_2(data)
    raise PinsFileError(f"pins file version {printable(version, limit=20)} is not one this agent-sentinel reads "
                        f"(it reads 1 and {PINS_VERSION})")


def _pins_from_version_1(data: dict[str, Any]) -> PinsFile:
    """{"version": 1, "tools": {name: fingerprint}}: every tool becomes a pin carried over from version 1."""
    _expect_keys(data, ("version", "tools"), "a version 1 pins file")
    tools = _section(data.get("tools", {}), "tools")
    pins = PinsFile(version=1)
    for name, sha in tools.items():
        if not isinstance(sha, str) or not _SHA256.fullmatch(sha):
            raise PinsFileError(f"tools '{printable(name, limit=80)}': a fingerprint must be 64 lowercase hex digits")
        pins.lists["tools"][name] = Pin(sha256_v1=sha)
    return pins


def _pins_from_version_2(data: dict[str, Any]) -> PinsFile:
    _expect_keys(data, ("version", *PINNED_LISTS, INSTRUCTIONS, SERVER), "a pins file")
    pins = PinsFile(version=PINS_VERSION)
    for kind in PINNED_LISTS:
        for name, entry in _section(data.get(kind, {}), kind).items():
            pins.lists[kind][name] = _pin_from(entry, kind, name)
    if INSTRUCTIONS in data:
        pins.instructions = _pin_from(data[INSTRUCTIONS], INSTRUCTIONS, None)
    if SERVER in data:
        pins.server = _server_pin_from(data[SERVER])
    return pins


def _server_pin_from(entry: Any) -> ServerPin:
    """Read the "server" section: every member known, every value text of bounded length or null."""
    if not isinstance(entry, dict):
        raise PinsFileError("\"server\" must be an object")
    _expect_keys(entry, ("first_seen", "launch", "info"), "\"server\"")
    first_seen = entry.get("first_seen")
    if first_seen is not None and (not isinstance(first_seen, str) or len(first_seen) > MAX_FIRST_SEEN_CHARS):
        raise PinsFileError("\"server\": \"first_seen\" must be a time written as text")
    if "launch" not in entry:
        raise PinsFileError("\"server\" needs a \"launch\"")
    launch = _server_values(entry["launch"], LAUNCH_FIELDS, "server.launch", MAX_SERVER_VALUE_CHARS)
    for name in ("script_sha256", "command_sha256"):
        sha = launch.get(name)
        if sha is not None and not _SHA256.fullmatch(sha):
            raise PinsFileError(f"\"server.launch\": \"{name}\" must be 64 lowercase hex digits or null")
    info = None
    if "info" in entry:
        # As long as server_info_value keeps a value: a shorter limit here would refuse a file the proxy wrote.
        info = _server_values(entry["info"], INFO_FIELDS, "server.info",
                              max(MAX_SERVER_INFO_CHARS, len(_HASHED) + 64))
    return ServerPin(launch=launch, info=info, first_seen=first_seen)


def _server_values(value: Any, fields: tuple[str, ...], where: str, longest: int) -> dict[str, str | None]:
    if not isinstance(value, dict):
        raise PinsFileError(f"\"{where}\" must be an object")
    _expect_keys(value, fields, f"\"{where}\"")
    found: dict[str, str | None] = {}
    for name in fields:
        item = value.get(name)
        if item is not None and (not isinstance(item, str) or len(item) > longest):
            raise PinsFileError(f"\"{where}\": \"{name}\" must be text of at most {longest} characters, or null")
        found[name] = item
    return found


def _section(value: Any, kind: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PinsFileError(f"\"{kind}\" must be an object of names")
    if len(value) > MAX_PINS_PER_LIST:
        raise PinsFileError(f"\"{kind}\" has {len(value)} entries; at most {MAX_PINS_PER_LIST} are read")
    for name in value:
        if not 0 < len(name) <= MAX_NAME_CHARS:
            raise PinsFileError(f"a name in \"{kind}\" is not 1 to {MAX_NAME_CHARS} characters long")
    return value


def _pin_from(entry: Any, kind: str, name: str | None) -> Pin:
    """Read one pin, checking that its stored definition (if any) belongs to it and has its fingerprint."""
    where = kind if name is None else f"{kind} '{printable(name, limit=80)}'"
    if not isinstance(entry, dict):
        raise PinsFileError(f"{where}: a pin must be an object")
    _expect_keys(entry, _PIN_KEYS, where)
    if "sha256_v1" in entry:
        if kind != "tools" or len(entry) != 1:
            raise PinsFileError(f"{where}: \"sha256_v1\" is only used alone, for a tool pinned by a version 1 file")
        return Pin(sha256_v1=_hex(entry["sha256_v1"], where))
    if "sha256" not in entry:
        raise PinsFileError(f"{where}: a pin needs a \"sha256\"")
    sha = _hex(entry["sha256"], where)
    first_seen = entry.get("first_seen")
    if first_seen is not None and (not isinstance(first_seen, str) or len(first_seen) > MAX_FIRST_SEEN_CHARS):
        raise PinsFileError(f"{where}: \"first_seen\" must be a time written as text")
    definition = entry.get("definition")
    if definition is not None:
        _check_definition(definition, kind, name, where)
        try:
            canonical = canonical_json(definition)
        except (ValueError, RecursionError):  # read, but nested more deeply than this Python writes
            raise PinsFileError(f"{where}: the stored definition cannot be checked against its sha256 (it is "
                                "nested too deeply)") from None
        if _sha256(canonical) != sha:
            raise PinsFileError(f"{where}: the stored definition does not match its sha256; "
                                "the file was edited by hand or damaged")
        if nests_deeper(canonical, MAX_DEFINITION_DEPTH):
            # 0.6.0 stored a definition at any depth. It is read as a pin without one, which is how this
            # version writes it: the fingerprint is what a listing is compared with.
            definition = None
    return Pin(sha256=sha, first_seen=first_seen, definition=definition)


def _check_definition(definition: Any, kind: str, name: str | None, where: str) -> None:
    if kind == INSTRUCTIONS:
        if not isinstance(definition, dict) or set(definition) != {INSTRUCTIONS} or not isinstance(
            definition[INSTRUCTIONS], str
        ):
            raise PinsFileError(f"{where}: the definition must be {{\"instructions\": <text>}}")
        return
    if not isinstance(definition, dict):
        raise PinsFileError(f"{where}: the definition must be an object")
    _expect_keys(definition, PINNED_FIELDS[kind], f"{where}: the definition")
    if definition.get("name") != name:
        raise PinsFileError(f"{where}: the definition has another name")


def _hex(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise PinsFileError(f"{where}: a fingerprint must be 64 lowercase hex digits")
    return value


def _expect_keys(value: dict[str, Any], allowed: tuple[str, ...], where: str) -> None:
    unknown = [key for key in value if key not in allowed]
    if unknown:
        raise PinsFileError(
            f"{where} has the unknown key '{printable(unknown[0], limit=80)}' (allowed: {', '.join(allowed)})"
        )


def pending_path(path: str | Path) -> Path:
    """Where the changed definitions of a pins file wait for the operator: "<pins file>.pending"."""
    path = Path(path)
    return path.with_name(path.name + ".pending")


def lock_path(path: str | Path) -> Path:
    """The lock file of a pins file: "<pins file>.lock", beside it. It is empty, and stays where it is."""
    path = Path(path)
    return path.with_name(path.name + ".lock")


@contextmanager
def pins_lock(path: str | Path) -> Iterator[None]:
    """Hold the lock of the pins file at `path` for a `with` block (see "Several writers" in the module docstring).

    For whoever reads the file, changes what it read and writes it: the
    proxy when it saves (ToolPins.save), and `agent-sentinel pins accept`
    and `forget`. One lock covers the pins file and the pending file beside
    it. OSError when the lock file cannot be made, or the lock is not free
    within LOCK_SECONDS: the caller then writes nothing.
    """
    lock = lock_path(path)
    _wait_for_the_others_turn(lock)
    with open(lock, "ab") as handle:
        try:
            lock_file(handle, LOCK_SECONDS)
        except OSError as exc:
            raise TimeoutError(f"the pins file is in use: its lock {lock} was not free within {LOCK_SECONDS:g} "
                               "seconds, so nothing was written") from exc
        try:
            yield
        finally:
            try:
                unlock_file(handle)
            finally:
                _let_go(lock)


# The lock this process let go of last, and when (time.monotonic): the one it waits LOCK_TURN_SECONDS to
# take again. One lock and no more, so nothing grows; a process writes one pins file.
_last_let_go: tuple[Path, float] | None = None
_last_let_go_guard = threading.Lock()


def _wait_for_the_others_turn(lock: Path) -> None:
    """Wait until LOCK_TURN_SECONDS have passed since this process let `lock` go, if it did."""
    with _last_let_go_guard:
        last = _last_let_go
    if last is not None and last[0] == lock:
        left = last[1] + LOCK_TURN_SECONDS - time.monotonic()
        if left > 0:
            time.sleep(min(left, LOCK_TURN_SECONDS))


def _let_go(lock: Path) -> None:
    global _last_let_go
    with _last_let_go_guard:
        _last_let_go = (lock, time.monotonic())


def now() -> str:
    """The time now, as a pin's first_seen: "2026-11-19T12:00:00Z" (UTC)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_pin(definition: dict[str, Any], stored_chars: int = 0) -> Pin:
    """A pin of a definition seen now; the definition is kept only within the limits.

    stored_chars: how much the file already stores in definitions
    (MAX_STORED_DEFINITION_CHARS bounds the total). Not kept either: a
    definition nested deeper than MAX_DEFINITION_DEPTH, or one the file's
    reader would refuse. The stored definition is a copy read back from the
    canonical text as that reader reads it, so it is exactly what was
    fingerprinted, and what the next start will read.
    """
    text = canonical_json(definition)
    keep = (len(text) <= MAX_DEFINITION_CHARS and stored_chars + len(text) <= MAX_STORED_DEFINITION_CHARS
            and not nests_deeper(text, MAX_DEFINITION_DEPTH))
    return Pin(sha256=_sha256(text), first_seen=now(), definition=_read_back(text) if keep else None)


# More digits in a row than the file's reader takes in one whole number (jsonutil.bounded_int). Tried only
# where a run of digits begins, so that a text of nothing but long runs is still read once, not once per digit.
_TOO_MANY_DIGITS = re.compile(r"(?<![0-9])[0-9]{%d}" % (jsonutil.MAX_INT_DIGITS + 1))


def _read_back(canonical: str) -> dict[str, Any] | None:
    """A definition read back from its canonical JSON; None when the file's strict reader would refuse it.

    That reader (jsonutil.loads) refuses NaN and Infinity, which only a
    program can put in a definition, and a whole number of more digits than
    jsonutil.MAX_INT_DIGITS, which a Python without a limit on such numbers
    reads from a server. Both are looked for here without that reader's
    hook for every number, which costs seconds on megabytes of numbers. As
    many digits in a row inside a string count too: that only leaves out a
    definition that could have been kept. Canonical JSON repeats no key.
    """
    if _TOO_MANY_DIGITS.search(canonical):
        return None
    try:
        return json.loads(canonical, parse_constant=jsonutil.no_constant)
    except (ValueError, RecursionError):
        return None


def stored_chars(pins: PinsFile) -> int:
    """How many characters of definitions a PinsFile stores (for MAX_STORED_DEFINITION_CHARS)."""
    every = [pin for section in pins.lists.values() for pin in section.values()]
    every += [pins.instructions] if pins.instructions is not None else []
    return sum(_definition_chars(pin) for pin in every)


def _definition_chars(pin: Pin | None) -> int:
    """How many characters the definition a pin stores takes as canonical JSON; none for a pin without one."""
    return len(canonical_json(pin.definition)) if pin is not None and pin.definition is not None else 0


def _fitting(name: str, pin: Pin, room: int) -> Pin | None:
    """A pin as `room` bytes of the file hold it: as it is, or as a fingerprint alone; None when not even that fits."""
    if _pin_bytes(name, pin) <= room:
        return pin
    bare = Pin(sha256=pin.sha256, first_seen=pin.first_seen)
    return bare if pin.definition is not None and _pin_bytes(name, bare) <= room else None


def _pins_at(path: Path) -> PinsFile:
    """The pins in the file at `path`; none when nothing is there, which is a first run. PinsFileError or OSError.

    A link that leads to no file is not nothing. Started without pins, every
    definition would be pinned afresh, and the first save would put a new
    file where the link was: it is refused, like a file that cannot be read.
    """
    if path.exists():
        return read_pins_file(path)
    if os.path.lexists(path):
        raise PinsFileError(f"{path}: the pins file is a link that leads to no file")
    return PinsFile()


# ---- the pins of one running proxy ----------------------------------------------------------

class ToolPins:
    """The pins of one server: in memory, and in a pins file when there is one. Thread-safe.

    Despite the name (kept from 0.4), it pins prompts, resource templates and
    the server's instructions as well as tools. Use one file per server. A
    changed entry stays removed while the proxy runs; its new definition
    waits in the pending file (see "Changes waiting") for `agent-sentinel
    pins accept`, after which the proxy is restarted.
    """

    def __init__(self, path: str | Path | None = None, enabled: bool = True, withhold_new: bool = False) -> None:
        """path: the pins file, read now if it exists (PinsFileError if it cannot be used); None to keep pins in memory.
        enabled: False pins nothing: every check answers SAME.
        withhold_new: an entry first seen once its list's baseline is written is held back, not pinned
                      (WITHHELD; see "New entries"). ValueError without a pins file, or with pins off: the
                      operator could not accept the entry, so it could never be let through.
        """
        if withhold_new and (path is None or not enabled):
            raise ValueError("withholding new entries needs a pins file, and pins on: they wait there for pins accept")
        self._enabled = enabled
        self._path = Path(path) if path else None
        self._lock = threading.Lock()
        self._pins = _pins_at(self._path) if self._path is not None else PinsFile()
        self._withhold_new = withhold_new
        # The lists whose baseline is written (see "New entries"): all of them when the file was read with a pin.
        listed_before = self._pins.instructions is not None or any(self._pins.lists.values())
        self._baselines: set[str] = set(PINNED_LISTS) if listed_before else set()
        self._stored_chars = stored_chars(self._pins)
        # What the pins of the lists take in the file as it is written (MAX_PINNED_BYTES bounds it).
        self._pinned_bytes = pinned_bytes(self._pins)
        self._unsaved = False
        # What this process pinned itself since it last wrote the file (section, name; INSTRUCTIONS, None for
        # the instructions): only these are written over what is on disk (see save).
        self._added: set[tuple[str, str | None]] = set()
        # The changed definitions seen by this process, for the pending file (see "Changes waiting"), with
        # what their definitions add up to and what those of the lists take in that file.
        self._pending = PinsFile()
        self._pending_chars = 0
        self._pending_bytes = 0
        self._pending_unsaved = False
        # The server's own pin (see "The server itself"): whether this process made or completed it, and whether
        # the launch it saw differs from the pin (its serverInfo is then never written into the pin).
        self._server_added = False
        self._server_launch_changed = False
        self._masked: Callable[[str], str] | None = None  # for launch_changes, as check_server_launch was given it

    @property
    def path(self) -> Path | None:
        """The pins file, or None when pins are kept in memory only."""
        return self._path

    def check(self, name: str, tool: dict[str, Any]) -> str:
        """check_item for a tool."""
        return self.check_item("tools", name, tool)

    @property
    def withholds_new(self) -> bool:
        """Whether an entry first seen after its list's baseline is held back (withhold_new)."""
        return self._withhold_new

    def close_baseline(self, kind: str) -> None:
        """Say that this run has seen the list `kind` to its end: from now on, with withhold_new, a new entry waits."""
        with self._lock:
            self._baselines.add(kind)

    def check_item(self, kind: str, name: str, item: dict[str, Any]) -> str:
        """Compare an entry of a list (PINNED_LISTS) with its pin: SAME, CHANGED, NEW (now pinned), FULL or WITHHELD.

        FULL is an entry seen for the first time that cannot be pinned: the
        list holds MAX_PINS_PER_LIST pins already, or the pins file has no
        room for another (MAX_PINNED_BYTES). WITHHELD is one seen for the
        first time after its list's baseline was written, with withhold_new:
        it is not pinned, and its definition waits in the pending file. An
        entry pinned by a version 1 file is compared over the members that
        version pinned; if they match, it is pinned anew with every member.
        """
        if not self._enabled:
            return SAME
        definition = definition_of(kind, item)
        sha = fingerprint(definition)
        with self._lock:
            pins = self._pins.lists[kind]
            pin = pins.get(name)
            if pin is None and self._withhold_new and kind in self._baselines:
                self._note_pending(kind, name, definition, sha)
                return WITHHELD
            if pin is None:
                if len(pins) >= MAX_PINS_PER_LIST or not self._pin(kind, name, definition):
                    return FULL
                return NEW
            if pin.sha256_v1 is not None:
                if pin.sha256_v1 != v1_fingerprint(item):
                    self._note_pending(kind, name, definition, sha)
                    return CHANGED
                # The members version 1 did not pin are trusted now. Without room for the new pin the old
                # one stays, and the entry is compared over the members of version 1 until there is.
                self._pin(kind, name, definition)
                return SAME
            if pin.sha256 == sha:
                return SAME
            self._note_pending(kind, name, definition, sha)
            return CHANGED

    def check_instructions(self, text: str) -> str:
        """Compare the server's instructions with their pin: SAME, CHANGED or NEW (now pinned)."""
        if not self._enabled:
            return SAME
        definition = {INSTRUCTIONS: text}
        sha = fingerprint(definition)
        with self._lock:
            if self._pins.instructions is None:
                self._pins.instructions = self._new_pin(definition, INSTRUCTIONS, None)
                return NEW
            if self._pins.instructions.sha256 == sha:
                return SAME
            self._note_pending(INSTRUCTIONS, None, definition, sha)
            return CHANGED

    def names(self, kind: str) -> list[str]:
        """The pinned names of one list, in the order they were pinned."""
        with self._lock:
            return list(self._pins.lists[kind])

    def holds(self, kind: str, name: str) -> bool:
        """Whether one list has a pin for this name: pinned on first use, or accepted with `pins accept`.
        With pins off (enabled=False), none: nothing is compared with them either."""
        with self._lock:
            return self._enabled and name in self._pins.lists[kind]

    def definitions(self, kind: str) -> dict[str, dict[str, Any]]:
        """The pinned definitions of one list that are kept, by name (a pin too large to keep, or carried
        over from version 1, has none). With pins off (enabled=False), nothing: nothing is compared either.

        The proxy reads the tools' annotations from them at startup, and the
        uriTemplate of a resource template it quarantines.
        """
        if not self._enabled:
            return {}
        with self._lock:
            return {name: pin.definition for name, pin in self._pins.lists[kind].items() if pin.definition is not None}

    def definition(self, kind: str, name: str) -> dict[str, Any] | None:
        """The pinned definition of one entry, if one is kept (see definitions); None otherwise."""
        if not self._enabled:
            return None
        with self._lock:
            pin = self._pins.lists[kind].get(name)
            return pin.definition if pin is not None else None

    @property
    def server_pin(self) -> ServerPin | None:
        """The server's own pin (proxy --pin-server), or None."""
        with self._lock:
            return self._pins.server

    def check_server_launch(self, launch: dict[str, str | None],
                            masked: Callable[[str], str] | None = None) -> tuple[str, list[str]]:
        """Compare how the server is launched (launch.launch_identity) with its pin.

        (NEW, []) pins it, (SAME, []), or (CHANGED, the fields that differ):
        the launch seen then waits in the pending file for `pins accept
        --server`. `masked` (launch.masked) lets a pin written before
        credentials were masked match the launch it was taken of
        (launch_changes); such a pin, and one without the command line's
        SHA-256, is completed with the launch seen.
        """
        if not self._enabled:
            return SAME, []
        launch = _kept_launch(launch)
        with self._lock:
            self._masked = masked
            pin = self._pins.server
            if pin is None:
                self._pins.server = ServerPin(launch=launch, first_seen=now())
                self._server_added = self._unsaved = True
                return NEW, []
            changed = launch_changes(pin.launch, launch, masked)
            if not changed:
                if server_changes(pin.launch, launch):  # a pin of an earlier form: completed
                    self._pins.server = ServerPin(launch=launch, info=pin.info, first_seen=pin.first_seen)
                    self._server_added = self._unsaved = True
                return SAME, []
            self._server_launch_changed = True
            self._note_server_pending(launch=launch)
            return CHANGED, changed

    def check_server_info(self, info: dict[str, str | None]) -> tuple[str, list[str]]:
        """Compare the serverInfo of a handshake ({"name", "version"}, see server_info_value) with the pin.

        (NEW, []) when none was pinned yet (it is now, unless the launch
        differed from its pin), (SAME, []), or (CHANGED, the fields): the
        identity seen then waits in the pending file.
        """
        if not self._enabled:
            return SAME, []
        info = _kept_info(info)
        with self._lock:
            pin = self._pins.server
            if self._server_launch_changed:
                self._note_server_pending(info=info)  # with the launch seen, for `pins accept --server`
            if pin is None or pin.info is None:
                if self._server_launch_changed:
                    return SAME, []  # the server is held back for its launch already; nothing new is trusted
                launch = pin.launch if pin is not None else {name: None for name in LAUNCH_FIELDS}
                self._pins.server = ServerPin(launch=dict(launch), info=dict(info),
                                              first_seen=pin.first_seen if pin is not None else now())
                self._server_added = self._unsaved = True
                return NEW, []
            changed = server_changes(pin.info, info)
            if not changed:
                return SAME, []
            self._note_server_pending(info=info)
            return CHANGED, changed

    def _note_server_pending(self, launch: dict[str, str | None] | None = None,
                             info: dict[str, str | None] | None = None) -> None:
        """Keep the server identity seen for the pending file: the pin with what differed put in. Lock held.

        After a changed launch, the pinned serverInfo is not carried over: a
        new launch (a new version) is expected to say something new, and once
        accepted the proxy pins what it says at its next start.
        """
        if self._path is None:
            return
        pinned = self._pins.server
        waiting = self._pending.server or ServerPin(
            launch=dict(pinned.launch) if pinned is not None else {name: None for name in LAUNCH_FIELDS},
            info=dict(pinned.info) if pinned is not None and pinned.info is not None
            and not self._server_launch_changed else None)
        self._pending.server = ServerPin(launch=dict(launch) if launch is not None else waiting.launch,
                                         info=dict(info) if info is not None else waiting.info, first_seen=now())
        self._pending_unsaved = True

    def save(self) -> None:
        """Write the pins file and the pending file, if there is a file and anything changed. Raises OSError.

        Under the pins file's lock (pins_lock), so that of two writers of one
        file neither undoes what the other has just written; when the lock
        cannot be had in LOCK_SECONDS, nothing is written. Never a file the
        reader would refuse either (PinsFileNotWritten): the file there
        stays as it was. Both are OSErrors, and what was not written is
        written by the next save that can.

        The pins file is written as it is on disk now, plus the pins this
        process made since it last wrote the file: a pin the operator
        accepted or forgot meanwhile (agent-sentinel pins accept / forget) is
        kept as they left it, even one this process made earlier. A pins file
        that has become unreadable is written from memory.
        """
        if self._path is None:
            return
        with self._lock:
            if not (self._unsaved or self._pending_unsaved):
                return
            with pins_lock(self._path):
                if self._unsaved:
                    write_pins_file(self._path, self._merged_with_disk())
                    self._unsaved = False
                    # Written: from now on the file on disk is the operator's to change. A pin missing from it
                    # later was forgotten on purpose, and must not be put back by the next save.
                    self._added.clear()
                    self._server_added = False
                if self._pending_unsaved:
                    self._write_pending()
                    self._pending_unsaved = False

    def _new_pin(self, definition: dict[str, Any], kind: str, name: str | None) -> Pin:
        """A pin for a definition seen now, which this process made. Called with the lock held."""
        pin = new_pin(definition, self._stored_chars)
        self._stored_chars += _definition_chars(pin)
        self._unsaved = True
        self._added.add((kind, name))
        return pin

    def _pin(self, kind: str, name: str, definition: dict[str, Any]) -> bool:
        """Pin an entry of a list as it is seen now, if the pins file can hold the pin. Called with the lock held.

        In place of the pin the entry has, when that is one carried over
        from version 1. False, and nothing changes, when the reader would
        refuse the file with this pin in it: when the name is not one it
        takes, or when the pins of the lists would take more of the file
        than MAX_PINNED_BYTES even with this one kept as a fingerprint alone.
        """
        if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME_CHARS:
            return False
        pins = self._pins.lists[kind]
        others = self._pinned_bytes - (_pin_bytes(name, pins[name]) if name in pins else 0)
        pin = _fitting(name, new_pin(definition, self._stored_chars), MAX_PINNED_BYTES - others)
        if pin is None:
            return False
        pins[name] = pin
        self._pinned_bytes = others + _pin_bytes(name, pin)
        self._stored_chars += _definition_chars(pin)
        self._unsaved = True
        self._added.add((kind, name))
        return True

    def _note_pending(self, kind: str, name: str | None, definition: dict[str, Any], sha: str) -> None:
        """Keep a changed definition for the pending file (only with a pins file). Called with the lock held.

        It takes the place of an earlier change of the same entry, and the
        room that one took. A change is not kept when its list already holds
        MAX_PINS_PER_LIST of them, or when the changes of the lists would
        take more of the pending file than MAX_PINNED_BYTES even with this
        one kept as a fingerprint alone: the entry is removed all the same,
        and `pins diff` has nothing to show for it.
        """
        if self._path is None:
            return
        waiting = self._pending.instructions if kind == INSTRUCTIONS else self._pending.lists[kind].get(name or "")
        if waiting is not None and waiting.sha256 == sha:
            return  # the same change, seen again
        if kind != INSTRUCTIONS and waiting is None and len(self._pending.lists[kind]) >= MAX_PINS_PER_LIST:
            return
        chars = self._pending_chars - _definition_chars(waiting)
        pin: Pin | None = new_pin(definition, chars)
        if kind == INSTRUCTIONS:
            self._pending.instructions = pin
        else:
            name = name or ""
            others = self._pending_bytes - (_pin_bytes(name, waiting) if waiting is not None else 0)
            pin = _fitting(name, pin, MAX_PINNED_BYTES - others)
            if pin is None:
                return
            self._pending.lists[kind][name] = pin
            self._pending_bytes = others + _pin_bytes(name, pin)
        self._pending_chars = chars + _definition_chars(pin)
        self._pending_unsaved = True

    def _write_pending(self) -> None:
        """Write the pending file: what waits on disk with this process's changes put in. Lock held.

        When that would be more than a reader takes (changes of other
        entries, kept from earlier runs), this process's changes are written
        alone, as for a pending file that cannot be read.
        """
        assert self._path is not None
        waiting = pending_path(self._path)
        try:
            write_pins_file(waiting, self._pending_merged_with_disk())
        except PinsFileNotWritten:
            write_pins_file(waiting, self._pending)

    def _merged_with_disk(self) -> PinsFile:
        """The pins file as it is on disk, with the pins this process made put in. Called with the lock held.

        A pin this process made replaces the one on disk only where the disk
        has none, or has one carried over from version 1 that this process
        upgraded. Without a readable file on disk, the pins in memory.
        """
        try:
            merged = read_pins_file(self._path) if self._path is not None and self._path.exists() else None
        except (OSError, ValueError):
            merged = None
        if merged is None:
            return self._pins
        for kind, name in sorted(self._added, key=lambda key: (key[0], key[1] or "")):
            ours = self._pins.instructions if kind == INSTRUCTIONS else self._pins.lists[kind].get(name or "")
            theirs = merged.instructions if kind == INSTRUCTIONS else merged.lists[kind].get(name or "")
            if ours is None or (theirs is not None and theirs.sha256_v1 is None):
                continue
            if kind == INSTRUCTIONS:
                merged.instructions = ours
            elif len(merged.lists[kind]) < MAX_PINS_PER_LIST or theirs is not None:
                merged.lists[kind][name or ""] = ours
        ours_server, theirs_server = self._pins.server, merged.server
        # The server pin this process made, or completed (with its serverInfo, or with what a pin of an
        # earlier form lacked), goes in where the disk has none, or has the same launch and no other
        # serverInfo; one the operator accepted meanwhile is kept.
        if self._server_added and ours_server is not None and (theirs_server is None or (
                not launch_changes(theirs_server.launch, ours_server.launch, self._masked)
                and (theirs_server.info is None or not server_changes(theirs_server.info, ours_server.info)))):
            merged.server = ours_server
        return merged

    def _pending_merged_with_disk(self) -> PinsFile:
        """The pending file on disk with this process's changes put in; it starts afresh if it cannot be read."""
        assert self._path is not None
        try:
            merged = read_pins_file(pending_path(self._path))
        except (OSError, ValueError):
            merged = PinsFile()
        for kind in PINNED_LISTS:
            for name, pin in self._pending.lists[kind].items():
                if name in merged.lists[kind] or len(merged.lists[kind]) < MAX_PINS_PER_LIST:
                    merged.lists[kind][name] = pin
        if self._pending.instructions is not None:
            merged.instructions = self._pending.instructions
        if self._pending.server is not None:
            merged.server = self._pending.server
        return merged
