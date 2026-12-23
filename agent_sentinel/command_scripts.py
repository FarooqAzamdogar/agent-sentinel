"""The shell scripts a command line runs, read with the line: for a command section's "scripts": "read".

"bash setup.sh" names a file, and what runs is in the file: an agent that may not run "curl ... | sh" can
write that line into a script with its file tool and run the script, and the line above reads "bash
setup.sh" as a command of no class. With `scripts`, a shell script the line runs is opened and each of its
command lines read as the line itself is: a class found there counts for the command that runs the script,
and says so. Claude Code Safety Net does the same ("Shell scripts run from files are read and checked",
its documentation, as a research pass summarised it on 2026-12-23).

Read: the file a shell is given ("bash x.sh", "sh -eu x.sh"; not "bash -c", whose text the reader reads
already), a file that is sourced ("source x.sh", ". x.sh"), and a program named by a path ("./x.sh",
"scripts/x.sh") that ends as a shell script does or starts with a shell's "#!" line. A path is taken from the
folder the command starts in (run_as), so without one only a full path is found. Bounds: MAX_SCRIPTS files a
line, MAX_SCRIPT_BYTES and MAX_SCRIPT_LINES of each, regular files only, no link followed.
Not read: what a script itself runs (one level), a script in another language, a file the line writes
before it runs it ("echo ... > x.sh; bash x.sh" is read before anything ran), a script whose path the line
builds from a variable, and a line of a script the reader cannot read, which is passed over: a script is
full of loops and functions this reader was not made for, and refusing each would refuse every script.
"""

from __future__ import annotations

import os
import re
import stat

from . import commands
from .commands import Reading

MAX_SCRIPTS = 4
MAX_SCRIPT_BYTES = 256 * 1024
MAX_SCRIPT_LINES = 2_000
MAX_SCRIPT_JOINED_LINES = 20
_SCRIPT_ENDINGS = (".sh", ".bash", ".zsh", ".ksh")
_SHELL_SHEBANG = re.compile(r"#![^\n]*\b(?:ba|z|da|k)?sh\b")
_SOURCING = frozenset({"source", "."})
_SHELL_OPTIONS_WITH_A_VALUE = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})


def _script_words(command: commands._Command) -> str | None:
    """The word of a simple command that names a script it runs, or None."""
    words = list(command.words)
    if command.program in commands._SHELL_PROGRAMS:
        skip = False
        for word in words:
            if skip:
                skip = False
            elif word in _SHELL_OPTIONS_WITH_A_VALUE:
                skip = True
            elif word == "-c" or (word.startswith("-") and not word.startswith("--") and "c" in word[1:]):
                return None  # a command given as text: read by the reader already
            elif word == "-s" or word == "--":
                return None if word == "-s" else next(iter(words[words.index(word) + 1:]), None)
            elif not word.startswith(("-", "+")):
                return word
        return None
    if command.program in _SOURCING:
        return words[0] if words else None
    written = command.written
    if written and ("/" in written or written.startswith(".")):
        return written
    return None


def _script_lines(path: str, by_a_shell: bool) -> list[tuple[int, str]] | None:
    """The command lines of a shell script, each with its line number, or None when the file is not one that
    is read: no regular file, larger than MAX_SCRIPT_BYTES, not text, or (unless a shell is given it) neither
    named as a shell script nor starting with a shell's "#!" line."""
    try:
        status = os.lstat(path)
        if not stat.S_ISREG(status.st_mode) or status.st_size > MAX_SCRIPT_BYTES:
            return None
        with open(path, "rb") as file:
            data = file.read(MAX_SCRIPT_BYTES)
    except OSError:
        return None
    if b"\x00" in data:
        return None
    text = data.decode("utf-8", "replace")
    if not by_a_shell and not path.lower().endswith(_SCRIPT_ENDINGS) and _SHELL_SHEBANG.match(text) is None:
        return None
    found: list[tuple[int, str]] = []
    pending: list[str] = []
    start = 0
    for number, line in enumerate(text.split("\n"), 1):
        stripped = line.strip()
        if not pending:
            if not stripped or stripped.startswith("#"):
                continue
            start = number
        pending.append(stripped)
        if stripped.endswith("\\") and len(pending) < MAX_SCRIPT_JOINED_LINES:
            pending[-1] = stripped[:-1]
            continue
        found.append((start, " ".join(pending)))
        pending = []
        if len(found) >= MAX_SCRIPT_LINES:
            break
    if pending:
        found.append((start, " ".join(pending)))
    return found


def with_scripts(reading: Reading, text: str, folder: str) -> Reading:
    """A reading with the classes of the shell scripts the line runs added to it (see above). The classes the
    line has by itself come first, so the reason a policy gives names the line's own doing where it has one."""
    try:
        simple = commands._read(text, "bash", commands._Budget(), 0)
    except (commands.Unreadable, ValueError, RecursionError):
        return reading  # the line was read once already; a second reading that fails adds nothing
    found = list(reading.findings)
    seen = {finding.kind for finding in found}
    opened = 0
    where = "" if folder == commands._UNKNOWN else folder
    for command in simple:
        word = _script_words(command)
        if word is None or opened >= MAX_SCRIPTS or commands._AN_EXPANSION.search(word) or "\x00" in word:
            continue
        path = os.path.expanduser(word)
        if not os.path.isabs(path):
            if not where:
                continue
            path = os.path.join(where, path)
        lines = _script_lines(os.path.normpath(path), command.program in commands._SHELL_PROGRAMS | _SOURCING)
        if lines is None:
            continue
        opened += 1
        name = commands._shortened(word)
        for number, line in lines:
            inner = commands._cached_reading(line[:commands.MAX_COMMAND_CHARS], "bash", where)
            for finding in inner.findings:
                if finding.kind in seen:
                    continue
                seen.add(finding.kind)
                found.append(commands._finding(
                    finding.kind, command,
                    f"runs the script '{name}', whose line {number} has: {finding.evidence}", finding.rule))
    return Reading(tuple(found)) if len(found) > len(reading.findings) else reading
