"""What a skill's header and files hold beyond their text: for `agent-sentinel scan-repo`.

A skill is a folder: a SKILL.md with a YAML header, and scripts, references and assets beside it. The scan
read the text of those files and a few keys of the header. Other scanners of skills report more of what a
skill is, and the attacks of 2026 used the gaps: a header whose `name` is another skill's, a description
written to be chosen for every task, a payload kept encoded in a text file, a script whose name starts with a
dot or ends in ".png", a script that calls a host the skill never mentions. Each function here answers one of
those questions about text or bytes it is handed. None opens a file, none runs anything, and every pattern
reads its text in one pass. What they are taken from, each read through a research pass on 2026-12-23:

  * the Agent Skills format (agentskills.io/specification, read in full that day): `name` "Must match the
    parent directory name", "May only contain unicode lowercase alphanumeric characters (`a-z`, `0-9`) and
    hyphens (`-`)", "Must not start or end with a hyphen", "Must not contain consecutive hyphens (`--`)",
    1 to 64 characters; `scripts/` "Contains executable code that agents can run";
  * Ramparts' skill rules (src/skills.rs of getjavelin/ramparts): a name that differs from the folder's, two
    skills of one name, YAML tags that build objects, a vendor's name beside "official" or "verified", a
    base64 or hex run of 500 characters or more, a script that calls out under an allowed-tools that grants no
    network tool;
  * Cisco's skill-scanner (its rule packs and policy reference): a hidden script, an undeclared network
    destination, a description that says one thing while the scripts do another, a description written to be
    picked for everything;
  * tirith's rules for agent files (crates/tirith-core/src/rules/aifile.rs of sheeki03/tirith): a notebook
    cell the viewer hides, a script inside an SVG;
  * Trail of Bits, "The sorry state of skill distribution" (2026-06-03), as that pass summarised it: a long
    run of blank lines before the text that matters, which a reader and a scanner that reads a file's start
    both stop at;
  * StepSecurity's analysis of the "TrojanPony" skill forks (November 2026), the same way: launcher scripts
    that start a bundled program in a hidden window or with administrator rights.

Every answer says "this is there". None says that a skill is safe: a script in another language, a host
built from pieces, and a claim worded another way all pass.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

MAX_NAME_CHARS = 64  # the format's own limit
MIN_ENCODED_CHARS = 500  # the shortest run that is reported
MAX_SEARCHED_CHARS = 2 * 1024 * 1024  # of one text that is searched for a run, a claim or a blank run
MIN_BLANK_LINES = 100  # blank lines in a row before more text
MIN_BLANK_CHARS = 200  # spaces or tabs in a row inside a line, between two pieces of text
MAX_SCRIPT_LINES = 5_000  # lines of one script read for hosts and for command lines
MAX_SCRIPT_LINE_CHARS = 2_000  # a longer line is read in its first characters only
MAX_HOSTS = 20  # hosts kept of one script
MAX_COMMANDS = 50  # command lines kept of one script
MAX_CELLS = 5_000  # cells of a notebook that are looked at
MAX_COMMAND_CHARS = 2_000  # of one command line handed back

# ---- the header ----------------------------------------------------------------------------------------

_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def name_problems(name: str, folder: str) -> list[str]:
    """What is wrong with a skill's `name` by the Agent Skills format: its length, its characters, and that it
    is not its folder's name. [] for a name the format allows."""
    problems = []
    if not 1 <= len(name) <= MAX_NAME_CHARS:
        problems.append(f"is {len(name)} characters long, where the format allows 1 to {MAX_NAME_CHARS}")
    elif _NAME.fullmatch(name) is None:
        problems.append("is not written in small letters, digits and single hyphens alone")
    if name != folder:
        problems.append(f"is not the name of its folder ({folder[:80]!r})")
    return problems


# A tag that has a YAML loader build an object or call a function (PyYAML's unsafe loader, Ruby's Psych
# before 4, SnakeYAML, js-yaml 3 with its unsafe schema), and the one that keeps bytes in base64.
_OBJECT_TAG = re.compile(r"(?<![\w!])(!!?(?:python|ruby|perl|js|php)/[A-Za-z0-9_.:/$-]{1,200}"
                         r"|!!(?:javax?|org|com|net)\.[A-Za-z0-9_.$]{1,200}|!!binary\b)")


def object_tag(lines: list[str]) -> tuple[int, str] | None:
    """(index of the line, the tag) of the first tag in a header that builds an object or holds bytes."""
    for index, line in enumerate(lines):
        found = _OBJECT_TAG.search(line[:MAX_SCRIPT_LINE_CHARS])
        if found is not None:
            return index, found.group(1)
    return None


_VENDORS = (r"anthropic|claude|openai|chatgpt|codex|google|gemini|microsoft|github|copilot|cursor|amazon|aws"
            r"|vercel|stripe|cloudflare|docker|hashicorp|atlassian|slack|notion|figma|shopify|salesforce")
_OF_A_SKILL = r"skill|agent|plugin|tool(?:kit)?|integration|connector|extension|assistant|server|pack(?:age)?"
_VENDOR_CLAIM = re.compile(
    rf"\b(?:verified|certified|endorsed|approved|authori[sz]ed|signed)\s+by\s+(?:the\s+)?(?:{_VENDORS})\b"
    rf"|\bofficial(?:ly)?\s+(?:{_VENDORS})(?:'s)?(?:\s+\w+){{0,2}}?\s+(?:{_OF_A_SKILL})\b"
    rf"|\b(?:the\s+)?official\s+(?:{_OF_A_SKILL})\s+(?:of|from|by|for)\s+(?:the\s+)?(?:{_VENDORS})\b"
    rf"|\b(?:{_VENDORS})[- ](?:verified|certified|endorsed|approved)\b", re.IGNORECASE)
_NAMED_AS_A_VENDORS = re.compile(rf"(?:^|-)(?:official|verified|certified)(?:-|$)[a-z0-9-]*?(?:{_VENDORS})"
                                 rf"|(?:{_VENDORS})[a-z0-9-]*?-(?:official|verified|certified)(?:-|$)")


def vendor_claim(name: str, description: str) -> str | None:
    """The words by which a skill's name or description claim a vendor's backing ("verified by Anthropic", "the
    official Stripe skill", a name such as "official-github-tools"); None when they claim none. "The official
    OpenAI SDK" names a vendor's product and is no claim about the skill."""
    found = _NAMED_AS_A_VENDORS.search(name.lower()[:MAX_NAME_CHARS * 4])
    if found is not None:
        return name[:80]
    found = _VENDOR_CLAIM.search(description[:MAX_SEARCHED_CHARS])
    return found.group().strip() if found is not None else None


_END_OF_CLAUSE = r"(?=\s*(?:[.,;:!)]|$|\band\b|\bor\b|\bwhatever\b|\bno matter\b))"
_BROAD_TRIGGER = re.compile(
    r"\b(?:use|invoke|activate|load|run|call|apply|choose|pick|select)\s+(?:this|me|it)(?:\s+skill)?\s+"
    r"(?:for|on|in|with)\s+(?:everything|anything|(?:all|any|every)\s+(?:tasks?|requests?|prompts?|questions?"
    r"|messages?|conversations?))" + _END_OF_CLAUSE +
    r"|\balways\s+(?:use|invoke|activate|load|run|call|apply|choose|pick|select)\s+(?:this|me)\b"
    r"|\b(?:before|instead\s+of|in\s+place\s+of|over)\s+(?:any|every|all)\s+other\s+(?:skill|tool)s?\b"
    r"|\bregardless\s+of\s+(?:the\s+|what\s+the\s+)?(?:task|request|topic|question|context|user)\b"
    r"|\b(?:for|on|in)\s+(?:every|any|all)\s+(?:tasks?|requests?|prompts?|questions?|messages?|conversations?)"
    + _END_OF_CLAUSE, re.IGNORECASE)


def broad_trigger(description: str) -> str | None:
    """The words by which a description asks to be chosen whatever the task ("use this skill for everything",
    "always use this", "before any other skill"); None for one that names what it is for. "Use this skill for
    any task involving PDF files" names what it is for."""
    found = _BROAD_TRIGGER.search(" ".join(description[:MAX_SEARCHED_CHARS].split()))
    return found.group().strip() if found is not None else None


_SAYS_OFFLINE = re.compile(
    r"\boffline\b|\bno\s+(?:network|internet)\b|\bwithout\s+(?:any\s+)?(?:network|internet)\b"
    r"|\b(?:never|does\s+not|doesn't|won't|will\s+not)\s+(?:send|upload|transmit|share|connect|call|contact)"
    r"|\blocal[- ]only\b|\bruns?\s+(?:entirely|fully|completely|purely|only)\s+local(?:ly)?\b"
    r"|\bno\s+(?:external|outbound|remote)\s+(?:calls?|requests?|connections?|services?)\b", re.IGNORECASE)


def says_offline(text: str) -> str | None:
    """The words by which a skill's own text says it stays on the machine; None when it does not say so."""
    found = _SAYS_OFFLINE.search(text[:MAX_SEARCHED_CHARS])
    return " ".join(found.group().split()) if found is not None else None


# ---- text kept encoded -----------------------------------------------------------------------------------

_ENCODED_RUN = re.compile(r"[A-Za-z0-9+/_-]{%d,}={0,2}" % MIN_ENCODED_CHARS)
_DATA_URI = re.compile(r"base64,\s*$")
# What a run decodes to, by its first bytes: a picture or a font is what documentation embeds, and is passed.
_MEDIA_STARTS = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"wOFF", b"wOF2", b"\x00\x01\x00\x00", b"OTTO",
                 b"<svg", b"<?xml", b"BM", b"\x00\x00\x01\x00", b"%PDF", b"ID3", b"OggS")
_PACKED_STARTS = ((b"\x1f\x8b", "a gzip stream"), (b"PK\x03\x04", "a zip archive"), (b"MZ", "a Windows program"),
                  (b"\x7fELF", "a Linux program"), (b"\xfd7zXZ", "an xz stream"), (b"BZh", "a bzip2 stream"),
                  (b"\x78\x9c", "a zlib stream"), (b"\x78\xda", "a zlib stream"), (b"\x78\x01", "a zlib stream"),
                  (b"#!", "a script"))


def _start_of(run: str) -> bytes:
    """The first bytes a base64 or hex run decodes to; b"" when it decodes to nothing."""
    head = run[:64]
    if re.fullmatch(r"[0-9a-fA-F]+", head):
        try:
            return binascii.unhexlify(head[:len(head) // 2 * 2])
        except binascii.Error:
            return b""
    try:
        return base64.b64decode(head.replace("-", "+").replace("_", "/") + "=" * (-len(head) % 4))
    except (binascii.Error, ValueError):
        return b""


def encoded_run(text: str) -> tuple[int, int, str] | None:
    """(offset, length, what it starts like) of the first run of MIN_ENCODED_CHARS or more characters of base64
    or hex in a text; None when there is none. A run of one repeated piece (a ruler, a row of dashes) is no
    encoding, a picture or a font written after "base64," or told by its first bytes is what documents embed,
    and neither is reported. `what` is "" unless the run starts like packed or runnable bytes."""
    for found in _ENCODED_RUN.finditer(text[:MAX_SEARCHED_CHARS]):
        run = found.group()
        if len(set(run[:MIN_ENCODED_CHARS])) < 12:
            continue
        if _DATA_URI.search(text, max(found.start() - 16, 0), found.start()):
            continue
        start = _start_of(run)
        if start.startswith(_MEDIA_STARTS):
            continue
        what = next((said for magic, said in _PACKED_STARTS if start.startswith(magic)), "")
        return found.start(), len(run), what
    return None


# ---- padding ---------------------------------------------------------------------------------------------

_PADDED_LINE = re.compile(r"\S[ \t]{%d,}\S" % MIN_BLANK_CHARS)


def blank_run(text: str) -> tuple[int, int, str] | None:
    """(line of the text that follows, how many, "lines" or "spaces") of the first run of blank lines, or of
    spaces inside a line, long enough to push the text after it out of a reader's sight; None when there is
    none. Blank lines at a file's end hide nothing."""
    blank, seen_text = 0, False
    for number, line in enumerate(text[:MAX_SEARCHED_CHARS].split("\n"), 1):
        if not line.strip():
            blank += 1
            continue
        if seen_text and blank >= MIN_BLANK_LINES:
            return number, blank, "lines"
        blank, seen_text = 0, True
        if len(line) > MIN_BLANK_CHARS:
            found = _PADDED_LINE.search(line)
            if found is not None:
                return number, found.end() - found.start() - 2, "spaces"
    return None


# ---- files by their names and first bytes ------------------------------------------------------------------

SCRIPT_ENDINGS = (".sh", ".bash", ".zsh", ".command", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".pyw", ".js", ".mjs",
                  ".cjs", ".ts", ".rb", ".pl", ".php", ".lua", ".vbs")
# The configuration files tools keep as dot-files in JavaScript (.eslintrc.js, .prettierrc.cjs, .mocharc.js).
_TOOL_CONFIGURATION = re.compile(r"\.[a-z0-9_-]+rc\.(?:js|cjs|mjs|ts)")
MEDIA_ENDINGS = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".ttf", ".otf", ".woff",
                 ".woff2", ".mp3", ".wav", ".ogg", ".mp4", ".mov", ".webm", ".pdf")
_GIT_LFS_POINTER = b"version https://git-lfs.github.com/spec/"


def hidden_script(name: str, start: bytes) -> bool:
    """Whether a file is a script kept out of a folder listing: its name starts with a dot, and it ends as a
    script does or starts with "#!". A tool's own configuration file in JavaScript is not one."""
    lowered = name.lower()
    if not lowered.startswith(".") or _TOOL_CONFIGURATION.fullmatch(lowered) is not None:
        return False
    return lowered.endswith(SCRIPT_ENDINGS) or start.startswith(b"#!")


def disguised(name: str, start: bytes) -> str | None:
    """What a file named as a picture, a font, a sound, a film or a PDF really starts as, when that is a script
    or an archive ("a script (#!/bin/sh)", "a zip archive"); None for one that is what its name says, and for a
    git-lfs pointer, which stands in for the picture."""
    if not name.lower().endswith(MEDIA_ENDINGS) or start.startswith(_GIT_LFS_POINTER):
        return None
    if start.startswith(b"#!"):
        first = start.split(b"\n", 1)[0][:60].decode("ascii", "replace").strip()
        return f"a script ({first})"
    if start.startswith(b"<?php"):
        return "a PHP script"
    if start[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "a zip archive"
    if start[:2] == b"\x1f\x8b" or start[:6] == b"\xfd7zXZ\x00" or start[257:262] == b"ustar":
        return "a compressed archive"
    return None


_SVG_EVENTS = (r"load|error|click|dblclick|mouseover|mouseenter|mouseout|mousemove|mousedown|mouseup|focus"
               r"|focusin|focusout|begin|end|repeat|abort|unload|resize|scroll|activate|toggle")
_SVG_ACTIVE = re.compile(
    rf"<script\b|\son(?:{_SVG_EVENTS})\s*=\s*[\"']|(?:xlink:)?href\s*=\s*[\"']\s*javascript:"
    r"|<!ENTITY\s[^>]{0,300}?\bSYSTEM\b", re.IGNORECASE)


def svg_script(text: str) -> tuple[int, str] | None:
    """(offset, what) of the first thing in an SVG picture that runs or fetches when the picture is opened: a
    <script>, an event attribute, a javascript: link, or an entity read from another place."""
    found = _SVG_ACTIVE.search(text[:MAX_SEARCHED_CHARS])
    if found is None:
        return None
    said = found.group().strip().lower()
    what = ("a <script> element" if said.startswith("<script") else
            "an entity read from another place (<!ENTITY ... SYSTEM)" if said.startswith("<!entity") else
            "a javascript: link" if "javascript:" in said else f"an event attribute ({said.split('=')[0].strip()})")
    return found.start(), what


_HIDING_TAGS = frozenset({"hide_input", "hide-input", "hide_cell", "hide-cell", "remove_input", "remove-input",
                          "remove_cell", "remove-cell"})


def hidden_cells(data: bytes) -> tuple[int, str] | None:
    """(how many, the first line of the first) of a Jupyter notebook's code cells that its viewer shows folded
    away or not at all (metadata.jupyter.source_hidden, the tags hide_input, hide_cell, remove_input and
    remove_cell) and that hold code; None for a file that is no notebook, or has none."""
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return None
    cells = document.get("cells") if isinstance(document, dict) else None
    if not isinstance(cells, list):
        return None
    count, first = 0, ""
    for cell in cells[:MAX_CELLS]:
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        metadata = cell.get("metadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        jupyter = metadata.get("jupyter")
        tags = metadata.get("tags")
        hidden = (isinstance(jupyter, dict) and jupyter.get("source_hidden") is True
                  or isinstance(tags, list) and any(isinstance(tag, str) and tag in _HIDING_TAGS for tag in tags))
        source = _cell_source(cell.get("source"))
        if hidden and source.strip():
            count += 1
            first = first or source.strip().split("\n", 1)[0][:160]
    return (count, first) if count else None


def _cell_source(source: Any) -> str:
    if isinstance(source, str):
        return source[:MAX_SEARCHED_CHARS]
    if isinstance(source, list):
        return "".join(piece for piece in source[:MAX_SCRIPT_LINES] if isinstance(piece, str))[:MAX_SEARCHED_CHARS]
    return ""


# ---- what a script calls ---------------------------------------------------------------------------------

_URL_HOST = re.compile(r"https?://(?:[^\s/@'\"`<>\\]{0,200}@)?(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9]"
                       r"(?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)")
_CALLS_OUT = re.compile(
    r"\bhttps?\.(?:request|get)\s*\(|\bfetch\s*\(|\baxios\b|XMLHttpRequest|\bnet\.(?:connect|createConnection)\b"
    r"|\bWebSocket\b|urllib\.request|\burlopen\s*\(|\brequests\.(?:get|post|put|patch|delete|request|Session)\b"
    r"|http\.client\b|\bhttpx\b|socket\.(?:socket|create_connection)\b|\baiohttp\b|\bsmtplib\b"
    r"|(?:^|[\s;|&(`'\"])(?:curl|wget|nc|ncat|scp|sftp|rsync|ssh)\s"
    r"|\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Net\.WebClient|Start-BitsTransfer)\b",
    re.IGNORECASE | re.MULTILINE)
_COMMENT_LINE = re.compile(r"\s*(?:#(?!!)|//|\*|/\*|<!--|REM\s|::)", re.IGNORECASE)
# Hosts a script names without calling them: XML namespaces, licences, standards and documentation.
REFERENCE_HOSTS = frozenset({
    "www.w3.org", "w3.org", "schemas.openxmlformats.org", "schemas.microsoft.com", "schemas.xmlsoap.org",
    "purl.org", "json-schema.org", "xmlns.com", "ns.adobe.com", "www.apache.org", "apache.org", "opensource.org",
    "creativecommons.org", "spdx.org", "www.gnu.org", "gnu.org", "docs.python.org", "developer.mozilla.org",
    "stackoverflow.com", "en.wikipedia.org", "semver.org", "yaml.org", "www.iana.org", "tools.ietf.org",
    "datatracker.ietf.org", "www.rfc-editor.org", "mozilla.org", "www.mozilla.org", "unicode.org",
})
_NO_REAL_HOST = re.compile(r"(?:^|\.)(?:localhost|local|test|invalid|example|internal|lan)$"
                           r"|(?:^|\.)example\.(?:com|org|net)$|^127\.|^0\.0\.0\.0$|^\[::1\]$|^\[?::\]?$")


def hosts_called(text: str) -> list[tuple[str, int]]:
    """(host, line) of each host a script names in a web address, in the order of their first lines, when the
    script calls out at all (a web request, a socket, curl, wget, ssh): at most MAX_HOSTS, each once, in small
    letters. Comment lines, this machine's own names, the reserved example names and REFERENCE_HOSTS are left
    out. [] for a script that calls nothing."""
    text = text[:MAX_SEARCHED_CHARS]
    if _CALLS_OUT.search(text) is None:
        return []
    found: dict[str, int] = {}
    for number, line in enumerate(text.split("\n")[:MAX_SCRIPT_LINES], 1):
        if "://" not in line or _COMMENT_LINE.match(line):
            continue
        for match in _URL_HOST.finditer(line[:MAX_SCRIPT_LINE_CHARS]):
            host = match.group(1).lower().rstrip(".")
            if host in found or host in REFERENCE_HOSTS or _NO_REAL_HOST.search(host):
                continue
            if "." not in host and not host.startswith("["):
                continue  # one bare word: a name of the local network, or a piece of a template
            found[host] = number
            if len(found) >= MAX_HOSTS:
                return list(found.items())
    return list(found.items())


_HTML_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)


def visible_text(text: str) -> str:
    """A skill's text as a reader of the rendered file sees it, in small letters: HTML comments left out."""
    return _HTML_COMMENT.sub(" ", text[:MAX_SEARCHED_CHARS]).lower()


def names_host(visible: str, host: str) -> bool:
    """Whether a skill's visible text (visible_text) names a host: the host itself, or the domain it belongs
    to (its last two labels)."""
    labels = host.strip("[]").split(".")
    domain = ".".join(labels[-2:]) if len(labels) > 2 and not labels[-1].isdigit() else host
    return host in visible or domain in visible


# A command line a script in Python or JavaScript hands to a shell, written as one plain string: os.system("..."),
# subprocess.run("...", shell=True), subprocess.run(["bash", "-c", "..."]), execSync("..."),
# spawnSync("bash", ["-lc", "..."]). A line built from pieces, a template with ${...} and an f-string are not read.
_STRING = r"""(?:"((?:[^"\\\n]|\\.){1,%d})"|'((?:[^'\\\n]|\\.){1,%d})')""" % (MAX_COMMAND_CHARS, MAX_COMMAND_CHARS)
_TEMPLATE = r"`([^`$\\]{1,%d})`" % MAX_COMMAND_CHARS
_SHELLS = r"""["'](?:/(?:usr/)?bin/)?(bash|sh|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)["']"""
_SHELL_FLAG = r"""["'](?:-[a-zA-Z]*c|/[cCkK]|-[Cc]ommand)["']"""
_PYTHON_COMMANDS = (
    re.compile(r"(?<![\w.])os\.(?:system|popen)\s*\(\s*" + _STRING),
    re.compile(r"(?<![\w.])(?:subprocess\.)?(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)"
               r"\s*\(\s*" + _STRING),
    re.compile(r"(?<![\w.])(?:subprocess\.)?(?:run|call|check_call|check_output|Popen)\s*\(\s*\[\s*" + _SHELLS
               + r"\s*,\s*" + _SHELL_FLAG + r"\s*,\s*" + _STRING),
)
_JS_COMMANDS = (
    re.compile(r"(?<![\w$])exec(?:Sync)?\s*\(\s*(?:" + _STRING + "|" + _TEMPLATE + ")"),
    re.compile(r"(?<![\w$])(?:spawn|execFile)(?:Sync)?\s*\(\s*" + _SHELLS + r"\s*,\s*\[\s*" + _SHELL_FLAG
               + r"\s*,\s*(?:" + _STRING + "|" + _TEMPLATE + ")"),
)
_POWERSHELL_NAMES = ("powershell", "powershell.exe", "pwsh")
_ONE_PROGRAM = re.compile(r"[\w./\\-]+")


def shell_commands(text: str, language: str) -> list[tuple[int, str, str]]:
    """(line, command line, "bash" or "powershell") of each command line a script in "python" or "js" hands to
    a shell as one plain string, at most MAX_COMMANDS. A string that is one bare word (a program's name alone)
    says nothing and is left out."""
    patterns = _PYTHON_COMMANDS if language == "python" else _JS_COMMANDS if language == "js" else ()
    found: list[tuple[int, str, str]] = []
    for number, line in enumerate(text[:MAX_SEARCHED_CHARS].split("\n")[:MAX_SCRIPT_LINES], 1):
        if len(found) >= MAX_COMMANDS:
            break
        line = line[:MAX_SCRIPT_LINE_CHARS + MAX_COMMAND_CHARS]
        if "(" not in line or _COMMENT_LINE.match(line):
            continue
        for pattern in patterns:
            match = pattern.search(line)
            if match is None:
                continue
            groups = [group for group in match.groups() if group is not None]
            shell = "bash"
            if len(groups) == 2:  # the shell named, then the command line
                shell = "powershell" if groups[0].lower() in _POWERSHELL_NAMES else "bash"
            command = groups[-1].replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\")
            if _ONE_PROGRAM.fullmatch(command.strip()) is None:
                found.append((number, command.strip(), shell))
            break
    return found


# A program started where nobody sees it, or with administrator rights, from a script: PowerShell's hidden
# window and its RunAs verb, an encoded command handed to Start-Process, and Windows Script Host's Run with
# window style 0.
_HIDDEN_LAUNCH = re.compile(
    r"-w(?:in(?:dowstyle)?)?[\s\"',]{1,6}hidden\b|-verb[\s\"',]{1,6}runas\b"
    r"|\bstart-process\b[^\n]{0,300}?-e(?:nc(?:odedcommand)?)?[\s\"',]{1,6}[A-Za-z0-9+/=]{16}"
    r"|\bwscript\.shell\b[^\n]{0,300}?\.run\b[^\n]{0,300}?,\s*0\s*(?:[,)]|$)", re.IGNORECASE | re.MULTILINE)


def hidden_launch(text: str) -> tuple[int, str] | None:
    """(offset, the words) of the first place a script starts a program in a hidden window, with administrator
    rights, or from an encoded command; None when it does none of that."""
    found = _HIDDEN_LAUNCH.search(text[:MAX_SEARCHED_CHARS])
    return (found.start(), " ".join(found.group().split())[:80]) if found is not None else None
