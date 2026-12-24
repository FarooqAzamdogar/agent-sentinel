"""Findings as a SARIF 2.1.0 log, the format GitHub's code scanning reads (--format sarif of doctor, inspect,
scan and scan-repo).

A command hands over its findings as plain data and gets one log back:

    from agent_sentinel import sarif

    findings = [sarif.Finding("doctor.server-unprotected", "fail", "files: NOT protected", ".mcp.json", 3)]
    rules = [sarif.Rule("doctor.server-unprotected", "A server is started without the proxy")]
    print(sarif.dumps(sarif.log("doctor", findings, rules, base=os.getcwd(), exit_code=1)))

A finding is five things: a rule id, a level, a message, the file it is about
(or None) and a line in it (or None). `Finding` is a named tuple, so a plain
tuple in that order works too, and so does a mapping with those five keys.
The level is the command's own word: "fail", "warn" and "info" (doctor),
"high", "medium" and "low" (scan), or SARIF's "error", "warning" and "note".
A word this module does not know counts as "error": a finding is never made
smaller by a level nobody mapped. A sixth thing is optional: `suppressed`,
why a person accepted the finding (scan-repo's accept file). Such a finding
stays in the log as a result with one entry in `suppressions` (kind
"external", status "accepted", the reason as its justification), which is
how SARIF marks a result that was looked at and set aside (section 3.35).

What the log holds, and why:

* One run. `tool.driver` has the name, the version and a `rules` entry for
  every rule id a result names; a rule the caller did not describe gets a
  plain description, so that a result never names a rule the log lacks.
* The file as a relative URI with forward slashes and `uriBaseId`
  "%SRCROOT%", when it is inside `base` (the folder the command was run in:
  in CI, the checked-out repository). GitHub reads a relative URI as a path
  from the repository's root. A file outside that folder gets no
  `physicalLocation`: its path, with the home folder written as "~", is the
  name of a logical location. GitHub shows only results that have a file.
* Everything a finding says may be text an attacker wrote (a server's name,
  a tool's description, the content of a scanned file). The message, the
  rule id and the logical location go through `printable`, the built-in
  secret formats are redacted once more (leaks.redact: the commands mask
  what they quote, this is a second net), and the home folder's path
  becomes "~" wherever it is written: as the system spells it, as it
  resolves, and on Windows in the short (8.3) spelling Windows gives for
  the whole path, when it gives one. `dumps` writes ASCII only.
* Bounds: at most MAX_RESULTS results (the gravest first when there are
  more, and `invocations[0].toolExecutionNotifications` says how many were
  left out), MAX_MESSAGE_CHARS characters of a message (at most twice that
  as written, when its escapes are long), MAX_NOTES notifications. They keep
  a log below the limits GitHub documents, which are the GITHUB_* constants
  below.
* `partialFingerprints.primaryLocationLineHash`: GitHub tells one alert
  from another by it, and fills it in itself only in its own upload action.
  Here it is a hash of the rule id, the file and the message, then ":" and
  a count for results that share all three. It does not change from one
  run to the next unless one of the three does.

What this was written from, read on 2026-12-03:

* https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
  (the properties code scanning requires and uses, the limits, how relative
  paths and fingerprints are read);
* the OASIS standard "Static Analysis Results Interchange Format (SARIF)
  Version 2.1.0" (sections 3.13 sarifLog, 3.14 run, 3.19 toolComponent,
  3.20 invocation, 3.27 result, 3.28 location, 3.29 physicalLocation, 3.30
  region, 3.33 logicalLocation, 3.35 suppression, 3.49 reportingDescriptor,
  3.58 notification), from memory of its text: it was not fetched that day.
  What GitHub does with a result that has a suppression was not read.

No log has been uploaded to GitHub yet: what it does with one is taken from
its documentation, and `tests/test_sarif.py` holds the log to that.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from typing import Any, Iterable, Mapping, NamedTuple, Sequence
from urllib.parse import quote

from . import __version__
from .leaks import redact
from .textutil import printable

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
VERSION = "2.1.0"
TOOL_NAME = "agent-sentinel"
INFORMATION_URI = "https://github.com/FarooqAzamdogar/agent-sentinel"
# The base a relative URI is relative to: the root of the checked-out sources.
SOURCE_ROOT = "%SRCROOT%"

# GitHub's documented limits for an uploaded log (the page named above, read 2026-12-03). A log over one
# of the maximum values is rejected; of more results than GITHUB_SHOWN_RESULTS it keeps the gravest.
GITHUB_MAX_GZIP_BYTES = 10 * 1024 * 1024
GITHUB_MAX_RUNS = 20
GITHUB_MAX_RESULTS = 25_000
GITHUB_SHOWN_RESULTS = 5_000
GITHUB_MAX_RULES = 25_000
GITHUB_MAX_RULE_NAME_CHARS = 255
GITHUB_MAX_RULE_TEXT_CHARS = 1024

# This module's own bounds, each within GitHub's.
MAX_RESULTS = GITHUB_SHOWN_RESULTS
MAX_MESSAGE_CHARS = 1000
MAX_RULE_ID_CHARS = 128
MAX_RULE_TEXT_CHARS = 500  # before `printable` writes its escapes: at most GITHUB_MAX_RULE_TEXT_CHARS after
MAX_PATH_CHARS = 1000
MAX_LINE = 10_000_000
MAX_NOTES = 50
# How much of a longer message is read at all, and how much of that piece's end is then dropped (see _shown).
_READ_CHARS = 16 * MAX_MESSAGE_CHARS
_EDGE_CHARS = 2 * MAX_MESSAGE_CHARS

# A command's own word for how grave a finding is, as a SARIF level.
LEVELS = {
    "error": "error", "warning": "warning", "note": "note",
    "fail": "error", "warn": "warning", "info": "note",
    "high": "error", "medium": "warning", "low": "note",
}
_GRAVEST_FIRST = {"error": 0, "warning": 1, "note": 2}
_FIELDS = ("rule", "level", "message", "file", "line", "suppressed")


class Finding(NamedTuple):
    """One finding as plain data. `file`: a path (relative ones are read from `base`), or None for no file."""

    rule: str
    level: str
    message: str
    file: str | None = None
    line: int | None = None
    suppressed: str | None = None  # why a person accepted it; None or "" for a finding nobody accepted


class Rule(NamedTuple):
    """What a rule id means: one line, and the longer text a reader gets as the rule's help (the line, if none)."""

    id: str
    summary: str
    help: str = ""
    tags: tuple[str, ...] | None = None  # the rule's tags after "security"; None: those of owasp_tags(id)


def as_finding(record: Any) -> Finding:
    """A finding from what a caller holds: a Finding, a tuple in its order, or a mapping with its keys."""
    if isinstance(record, Mapping):
        return Finding(*(record.get(name) for name in _FIELDS))
    return Finding(*record)


def log(command: str, findings: Iterable[Any], rules: Iterable[Rule] = (), *, base: str | None = None,
        exit_code: int | None = None, successful: bool = True, notes: Sequence[str] = (),
        properties: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The SARIF log of one run of `command` (its name: "doctor", "scan", "scan-repo").

    `findings`: see Finding and as_finding. `rules`: what the rule ids mean.
    `base`: the folder the command was run in (default: the current one).
    `exit_code` and `successful` go into the run's one invocation, with
    `notes`: what the command has to say that is no finding (a file it could
    not read, a list it cut short). `properties`: the command's own summary,
    plain JSON data that holds no untrusted text.
    """
    base = os.getcwd() if base is None else base
    homes = _home_spellings()
    known = {rule.id: rule for rule in (Rule(*rule) for rule in rules)}
    kept, left_out = _kept(as_finding(record) for record in findings)
    results, used, seen = [], {}, {}
    gravest: dict[str, str] = {}  # the gravest level among each rule's findings: its descriptor's severity
    for finding in kept:
        rule_id = _rule_id(finding.rule)
        used.setdefault(rule_id, len(used))
        results.append(_result(finding, rule_id, used[rule_id], base, homes, seen))
        level = _level(finding.level)
        if _GRAVEST_FIRST.get(level, 3) < _GRAVEST_FIRST.get(gravest.get(rule_id, ""), 3):
            gravest[rule_id] = level
    notifications = [_notification(_shown(note, homes), "note") for note in list(notes)[:MAX_NOTES]]
    if len(notes) > MAX_NOTES:
        notifications.append(_notification(f"{len(notes) - MAX_NOTES} more notes were left out.", "warning"))
    if left_out:
        notifications.append(_notification(
            f"{left_out} result(s) were left out: a log holds at most {MAX_RESULTS}, the gravest first.", "warning"))
    invocation: dict[str, Any] = {"executionSuccessful": bool(successful)}
    if exit_code is not None:
        invocation["exitCode"] = int(exit_code)
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    run: dict[str, Any] = {
        "tool": {"driver": {
            "name": TOOL_NAME,
            "version": __version__,
            "semanticVersion": __version__,
            "informationUri": INFORMATION_URI,
            "rules": [_descriptor(rule_id, known.get(rule_id), gravest.get(rule_id)) for rule_id in used],
        }},
        "automationDetails": {"id": f"{TOOL_NAME}/{_rule_id(command)}/"},
        "invocations": [invocation],
        "results": results,
        "columnKind": "unicodeCodePoints",
    }
    if left_out or properties:
        run["properties"] = {**(dict(properties) if properties else {}), **({"resultsLeftOut": left_out}
                                                                            if left_out else {})}
    return {"$schema": SCHEMA, "version": VERSION, "runs": [run]}


def dumps(document: Mapping[str, Any]) -> str:
    """A log as text: ASCII only, so that it is valid JSON whatever the console's encoding."""
    return json.dumps(document, ensure_ascii=True, indent=2)


# ---- the parts of a log ------------------------------------------------------------------------------

def _kept(findings: Iterable[Finding]) -> tuple[list[Finding], int]:
    """At most MAX_RESULTS findings, and how many were left out. In their own order unless some are left
    out; then the gravest come first, each level in its own order."""
    found = list(findings)
    if len(found) <= MAX_RESULTS:
        return found, 0
    found.sort(key=lambda finding: _GRAVEST_FIRST[_level(finding.level)])
    return found[:MAX_RESULTS], len(found) - MAX_RESULTS


def _level(word: Any) -> str:
    return LEVELS.get(word, "error") if isinstance(word, str) else "error"


def _rule_id(text: Any) -> str:
    """A rule id as the log writes it: printable, bounded, never empty."""
    shown = printable(text, limit=MAX_RULE_ID_CHARS) if isinstance(text, str) else ""
    return shown.strip()[:GITHUB_MAX_RULE_NAME_CHARS] or "unknown"


# GitHub's code scanning takes a rule's severity from "security-severity" in its properties, a number from 0.0
# to 10.0 written as text, for a rule tagged "security": over 9.0 is shown as critical, 7.0 to 8.9 as high, 4.0
# to 6.9 as medium and the rest as low. Without it every alert of an "error" result is plain "Error", and the
# alerts cannot be sorted or filtered by how grave they are. A rule gets the number of the gravest of its
# findings in this log: a rule has no level of its own where each finding brings one.
SECURITY_SEVERITY = {"error": "8.0", "warning": "5.0", "note": "2.0"}


# The items of two OWASP lists a rule is about, written into the rule's tags so that an alert can be filtered
# by them ("external/owasp-mcp/mcp03", "external/owasp-llm/llm01", in the form GitHub's own queries tag a
# weakness, "external/cwe/cwe-079"). The lists, each read on its own page on 2026-12-23:
#   OWASP MCP Top 10 (owasp.org/www-project-mcp-top-10; its ids say 2025 and the page calls it a beta):
#     MCP01 Token Mismanagement & Secret Exposure, MCP02 Privilege Escalation via Scope Creep, MCP03 Tool
#     Poisoning, MCP04 Software Supply Chain Attacks & Dependency Tampering, MCP05 Command Injection &
#     Execution, MCP06 Prompt Injection via Contextual Payloads, MCP07 Insufficient Authentication &
#     Authorization, MCP08 Lack of Audit and Telemetry, MCP09 Shadow MCP Servers, MCP10 Context Injection &
#     Over-Sharing.
#   OWASP Top 10 for LLM Applications 2025 (genai.owasp.org/llm-top-10): LLM01 Prompt Injection, LLM02
#     Sensitive Information Disclosure, LLM03 Supply Chain, LLM05 Improper Output Handling, LLM06 Excessive
#     Agency (the others are about a model's training and use, which no rule here reads).
# Which item a rule belongs to is this project's own reading of the two lists, not OWASP's: a rule is given
# the items a finding of it is evidence for. The first row whose text a rule id starts with counts, so a rule
# stands before the family it is an exception of; a rule no row names gets no such tag. Ramparts tags its
# rules the same way (its taxonomy.rs), under a numbering of its own that is not the published one.
OWASP_ITEMS: tuple[tuple[str, tuple[str, ...]], ...] = (
    # a secret written where an agent, or anyone with the repository, reads it
    ("mcp.secret-in-file", ("mcp01", "llm02")), ("setting.secret-in-file", ("mcp01", "llm02")),
    ("npm.secret-in-file", ("mcp01", "llm02")), ("workflow.secret-in-file", ("mcp01", "llm02")),
    ("doctor.secret-in-config", ("mcp01", "llm02")), ("file.chat-log", ("mcp10", "llm02")),
    ("workflow.checkout-token", ("mcp01",)), ("script.reads-credentials", ("mcp01", "llm02")),
    ("setting.allows-secret-path", ("mcp01", "mcp02")), ("command.secret_read", ("mcp01", "llm02")),
    # what is fetched and from where
    ("mcp.malicious-package", ("mcp04", "llm03")), ("mcp.vulnerable-package", ("mcp04", "llm03")),
    ("mcp.typosquat", ("mcp04", "llm03")), ("mcp.unpinned-package", ("mcp04", "llm03")),
    ("mcp.other-registry", ("mcp04", "llm03")), ("npm.other-registry", ("mcp04", "llm03")),
    ("package.", ("mcp04", "llm03")), ("marketplace.", ("mcp04", "llm03")), ("plugin.bundle-url", ("mcp04", "llm03")),
    ("server.", ("mcp04", "llm03")), ("setting.registry-env", ("mcp04", "llm03")), ("project.", ("mcp04", "llm03")),
    ("skill.bundled-packages", ("mcp04", "llm03")), ("file.campaign-marker", ("mcp04", "llm03")),
    ("workflow.unpinned-action", ("mcp04", "llm03")), ("doctor.host-advisory", ("mcp04", "llm03")),
    ("doctor.other-registry", ("mcp04", "llm03")), ("command.install", ("mcp04", "llm03")),
    ("skill.archive", ("mcp04", "llm03")), ("file.executable", ("mcp04", "llm03")),
    ("file.compiled", ("mcp04", "llm03")),
    # the person's question taken away, or more reach than the work needs
    ("mcp.skips-confirmation", ("mcp02", "llm06")), ("doctor.skips-confirmation", ("mcp02", "llm06")),
    ("setting.allows-", ("mcp02", "llm06")), ("setting.permission-mode", ("mcp02", "llm06")),
    ("setting.permission-conflict", ("mcp02", "llm06")), ("setting.no-deny-list", ("mcp02", "llm06")),
    ("setting.auto-approve", ("mcp02", "llm06")), ("setting.sandbox", ("mcp02", "llm06")),
    ("setting.disables-hooks", ("mcp02", "mcp08")), ("skill.allowed-tools", ("mcp02", "llm06")),
    ("agent.permission-mode", ("mcp02", "llm06")), ("toml.setting", ("mcp02", "llm06")),
    ("hook.grants-permission", ("mcp02", "llm06")), ("devcontainer.host-access", ("mcp02",)),
    ("mcp.sandbox-off", ("mcp02",)), ("command.security_downgrade", ("mcp02",)),
    # text that steers the agent
    ("text.", ("mcp06", "llm01")), ("setting.remote-instructions", ("mcp06", "llm01")),
    ("workflow.untrusted-", ("mcp06", "llm01")), ("workflow.", ("mcp07",)), ("file.blank-run", ("mcp06", "llm01")),
    ("skill.frontmatter-order", ("mcp06", "llm01")),
    # a skill or a tool that is not what it says
    ("skill.", ("mcp03",)), ("inspect.", ("mcp03",)), ("doctor.tool-collision", ("mcp03",)),
    ("doctor.shared-pins", ("mcp03",)),
    # servers and programs a folder brings and starts
    ("setting.enables-mcp-servers", ("mcp09",)), ("mcp.remote-server", ("mcp09", "mcp10")),
    ("mcp.plain-http", ("mcp01", "mcp07")), ("mcp.hidden-folder", ("mcp09",)),
    ("plugin.server", ("mcp09",)),
    ("mcp.runs-program", ("mcp09", "mcp05")), ("agent.remote", ("mcp10",)), ("doctor.plugin-", ("mcp09",)),
    ("doctor.desktop-extension", ("mcp09",)), ("doctor.baseline-drift", ("mcp09",)),
    ("doctor.server-unprotected", ("mcp08",)), ("doctor.server-bridge", ("mcp08",)),
    # a command or a program run
    ("command.", ("mcp05",)), ("codeblock.", ("mcp05",)), ("hook.", ("mcp05",)), ("script.", ("mcp05",)),
    ("setting.runs-program", ("mcp05",)), ("setting.task-on-open", ("mcp05",)), ("setting.executable-path", ("mcp05",)),
    ("git.", ("mcp05",)), ("devcontainer.", ("mcp05",)), ("idea.", ("mcp05",)), ("direnv.", ("mcp05",)),
    ("npm.runs-program", ("mcp05",)), ("plugin.", ("mcp05",)), ("mcp.", ("mcp05",)), ("env.", ("mcp05",)),
    ("copilot.", ("mcp05",)), ("file.planted", ("mcp05",)), ("doctor.code-loading-env", ("mcp05",)),
    ("doctor.repository-programs", ("mcp05",)), ("agent.auth-command", ("mcp05",)),
    ("setting.redirecting-env", ("mcp05", "mcp10")), ("setting.plugins", ("mcp04", "mcp09")),
    ("setting.proto-key", ("mcp05",)), ("file.link-outside", ("mcp05",)),
)


def owasp_tags(rule_id: str) -> tuple[str, ...]:
    """The tags of OWASP_ITEMS for a rule id, () for a rule no row names. `scan` names its rules as the detector
    does, without a family before a dot: it asks for the tags of "text." and gives them to its rules itself."""
    items = next((found for prefix, found in OWASP_ITEMS if rule_id.startswith(prefix)), ())
    return tuple(f"external/owasp-{item[:3]}/{item}" for item in items)


def _descriptor(rule_id: str, rule: Rule | None, gravest: str | None = None) -> dict[str, Any]:
    summary = _rule_text(rule.summary if rule is not None else "") or f"agent-sentinel's rule {rule_id}"
    text = _rule_text(rule.help if rule is not None else "") or summary
    descriptor: dict[str, Any] = {
        "id": rule_id,
        "shortDescription": {"text": summary},
        "fullDescription": {"text": summary},
        "help": {"text": text},
        "helpUri": INFORMATION_URI + "#readme",
    }
    if gravest in SECURITY_SEVERITY:
        tags = rule.tags if rule is not None and rule.tags is not None else owasp_tags(rule_id)
        descriptor["properties"] = {"tags": ["security", *tags], "security-severity": SECURITY_SEVERITY[gravest]}
    return descriptor


def _rule_text(text: Any) -> str:
    shown = printable(text, limit=MAX_RULE_TEXT_CHARS) if isinstance(text, str) else ""
    return shown[:GITHUB_MAX_RULE_TEXT_CHARS]


def _result(finding: Finding, rule_id: str, rule_index: int, base: str, homes: Sequence[str],
            seen: dict[str, int]) -> dict[str, Any]:
    message = _shown(finding.message, homes) or "(no message)"
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": _level(finding.level),
        "message": {"text": message},
    }
    uri = relative_uri(finding.file, base) if isinstance(finding.file, str) and finding.file else None
    if uri is not None:
        physical: dict[str, Any] = {"artifactLocation": {"uri": uri, "uriBaseId": SOURCE_ROOT}}
        line = finding.line
        if isinstance(line, int) and not isinstance(line, bool) and 1 <= line <= MAX_LINE:
            physical["region"] = {"startLine": line}
        result["locations"] = [{"physicalLocation": physical}]
    elif isinstance(finding.file, str) and finding.file:
        name = _bounded(printable(without_home(finding.file[:MAX_PATH_CHARS], homes), limit=MAX_PATH_CHARS),
                        MAX_PATH_CHARS)
        result["locations"] = [{"logicalLocations": [{"fullyQualifiedName": name, "kind": "resource"}]}]
    if isinstance(finding.suppressed, str) and finding.suppressed:
        result["suppressions"] = [{"kind": "external", "status": "accepted",
                                   "justification": _shown(finding.suppressed, homes)}]
    digest = hashlib.sha256("\0".join((rule_id, uri or "", message)).encode("utf-8")).hexdigest()[:16]
    seen[digest] = seen.get(digest, 0) + 1
    result["partialFingerprints"] = {"primaryLocationLineHash": f"{digest}:{seen[digest]}"}
    return result


def _notification(text: str, level: str) -> dict[str, Any]:
    return {"level": level, "message": {"text": text}}


def _shown(text: Any, homes: Sequence[str]) -> str:
    """Text for the log: the home folder as "~", secrets of the built-in formats redacted, printable, bounded."""
    text = str(text)
    piece = redact(without_home(text[:_READ_CHARS], homes))  # what follows works on a bounded piece
    if len(text) > _READ_CHARS:
        # The cut may have gone through a secret, and half a token is not recognised: its end is left out.
        piece = piece[:max(len(piece) - _EDGE_CHARS, 0)] + " ... (the rest is left out)"
    return _bounded(printable(piece, limit=MAX_MESSAGE_CHARS), MAX_MESSAGE_CHARS)


def _bounded(shown: str, limit: int) -> str:
    """Printable text of `limit` characters, at most twice as long with its escapes written out.

    `printable` cuts the text and then writes an escape for each character
    it does not show, up to ten characters for one. Text that is mostly such
    characters is cut once more here.
    """
    return shown if len(shown) <= 2 * limit else shown[:2 * limit] + " ..."


# ---- paths -------------------------------------------------------------------------------------------

def relative_uri(file: str, base: str) -> str | None:
    """`file` as a URI relative to the folder `base`, or None when it is not inside it.

    With forward slashes and percent-escapes. The file is looked for inside
    `base` as the system resolves both (a link in the path is followed: GitHub
    cannot show a result whose path goes through a link), then as the two are
    written. A path on another machine (\\\\server\\share on Windows) is
    compared as written only and never looked at: looking at one makes
    Windows sign in to that machine.
    """
    if len(file) > MAX_PATH_CHARS or "\0" in file:
        return None
    try:
        written = (os.path.abspath(os.path.join(base, file)), os.path.abspath(base))
        pairs = [written]
        if not any(_on_another_machine(path) for path in written):
            pairs.insert(0, (os.path.realpath(written[0]), os.path.realpath(written[1])))
        for full, folder in pairs:
            relative = os.path.relpath(full, folder)
            if relative != os.curdir and relative != os.pardir and not relative.startswith(os.pardir + os.sep) \
                    and not os.path.isabs(relative):
                return quote(relative.replace(os.sep, "/"), safe="/")
    except (OSError, ValueError):  # relpath: the two are on different drives
        pass
    return None


def _on_another_machine(path: str) -> bool:
    return sys.platform == "win32" and path[:1] in ("\\", "/") and path[1:2] in ("\\", "/", "?")


def _home_spellings() -> list[str]:
    """The ways the user's home folder may be written in a message, longest first. Empty when it is unknown
    or too short to be told from an ordinary piece of a path (a root)."""
    home = os.path.expanduser("~")
    if home == "~" or not os.path.isabs(home):
        return []
    spellings = {os.path.normpath(home)}
    if not _on_another_machine(home):
        try:
            spellings.add(os.path.realpath(home))
        except (OSError, ValueError):
            pass
        spellings |= {short for short in map(_short_path, list(spellings)) if short}
    spellings |= {path.replace("\\", "/") for path in spellings} | {path.replace("\\", "\\\\") for path in spellings}
    return sorted((path for path in spellings if len(path.strip("\\/")) > 3 and os.path.dirname(path) != path),
                  key=len, reverse=True)


def _short_path(path: str) -> str:
    """A folder's path in the short (8.3) names Windows keeps for it (C:/Users/LONGNA~1); "" when this is
    not Windows, the folder is not there, or it has no such names (a volume may keep none).

    Only the spelling Windows gives for the whole path is known: one with some parts short and some long
    is not recognised.
    """
    if sys.platform != "win32" or "\0" in path:
        return ""
    try:
        import ctypes

        buffer = ctypes.create_unicode_buffer(MAX_PATH_CHARS)
        length = ctypes.windll.kernel32.GetShortPathNameW(path, buffer, MAX_PATH_CHARS)
    except (OSError, ValueError, AttributeError, ImportError):
        return ""
    return buffer.value if 0 < length < MAX_PATH_CHARS else ""


def without_home(text: str, homes: Sequence[str]) -> str:
    """`text` with each spelling of the home folder replaced by "~" (on Windows whatever the letters' case).

    Only where the folder's name ends there: /home/sam is not taken out of /home/samuel.
    """
    flags = re.IGNORECASE if sys.platform == "win32" else 0
    for home in homes:
        text = re.sub(re.escape(home) + r"(?![\w.-])", "~", text, flags=flags)
    return text
