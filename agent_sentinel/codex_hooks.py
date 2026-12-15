"""The firewall inside OpenAI's Codex CLI: its hook contract, read in and written out. The judgement is hosts.py's.

Written from Codex's hooks guide and its source at the release tag
rust-v0.173.0, as they were read on 2026-12-03, and brought in line with the
hook changes merged up to 2026-12-09 (see "Tool names" below and #65077
under Bash). It has NOT been run against Codex: nothing here was tried with a
real `codex`.

What Codex sends (one JSON object on stdin) and what this module reads of it
----------------------------------------------------------------------------
Every event: `hook_event_name`, `session_id`, `cwd`. An event with another
name than the four below is refused, and so is a field of the wrong type.
Fields this module does not read are left alone: Codex adds new ones.

PreToolUse         `tool_name`, `tool_use_id`, `tool_input`. Judged before the call (hosts.judge_call).
PermissionRequest  `tool_name`, `tool_input` (which may also hold a `description`); no `tool_use_id`.
                   Codex sends it when it is about to ask the user to approve a call.
PostToolUse        the fields of PreToolUse and `tool_response`. Scanned (hosts.judge_result).
SessionStart       `source`: startup, resume, clear, compact or fork.

The arguments the policy judges, by tool (judged_arguments):

Bash               Codex's shell tool, whatever shell runs it. `tool_input` is {"command": TEXT} and
                   nothing else; the policy's rule for Bash and its command section judge the text.
                   The text is read as run in the event's `cwd` (commands.run_as): a name relative
                   to it is judged as the path it is, and a command that starts inside a protected
                   folder as one that changed into it. Codex's source says `cwd` "may be" the
                   tool's own folder; that it always is was not confirmed. Which shell runs the
                   tool on Windows is not recorded either, so there the text is read as Bash, as
                   PowerShell and as cmd.exe would run it, and the strictest reading holds
                   (shell_readers).
                   A command that holds the first line of a patch is refused. Codex can take an
                   `apply_patch` heredoc out of a shell command and apply the patch itself; until
                   rust-v0.175.0 that "ran shell hooks but bypassed `apply_patch` hooks", and from
                   that release on the apply_patch hooks run as well, after the shell's ("Run patch
                   hooks for intercepted `apply_patch` commands", #65077, read 2026-12-09). The
                   hook is not told which version runs it, and what the apply_patch event holds
                   for such a patch was not read, so the refusal stays.
apply_patch        Every file write and edit. `tool_input` is {"command": the whole patch} and
                   nothing else. The files are only in that text, so it is read here (patched_files)
                   and the policy is given "command" (the patch) and "paths": every file the patch
                   adds, updates, deletes or moves, a move as both its names, each joined to the
                   event's `cwd` when it is not a full path. A rule for apply_patch judges "paths" as
                   a rule for Claude Code's Write judges "file_path". A patch that cannot be read
                   with certainty is refused. The lines that name a file are those of Codex's parser
                   (patched_files says which source files, and what is refused that Codex takes).
                   Codex joins a name to the folder it is given by its caller, and to a folder
                   inside it when the patch came in a shell command as `cd DIR && apply_patch`
                   (invocation.rs); that the caller's folder is the event's `cwd` is outside the
                   crate that was read. Such a command reaches the shell's hook first (#65077, above).
mcp__SERVER__TOOL  An MCP tool: `tool_input` is the tool's arguments. Codex sends the raw text when
                   they were not valid JSON; that is refused. Nothing says where the server comes
                   from, so a tool rule with "sources" refuses every call.
anything else      Codex's other function tools (update_plan, spawn_agent ...): the arguments, which
                   must be a JSON object. A tool the policy has no rule for gets its default.

Tool names. A function tool that Codex keeps in a namespace reaches the hooks
under its qualified name, with two exceptions merged since rust-v0.173.0: the
goal tools keep their plain names in PreToolUse and PostToolUse payloads
(`get_goal`, `create_goal`, `update_goal`), because "Prefixing those names would
break exact-match hook configurations" (#65938, merged 2026-12-05); and
permission requests moved into a `permissions` namespace, named
`tools.permissions__request_permissions` in Code Mode, while the change says it
"preserve[s] the `request_permissions` hook name" (#66134, 2026-12-07). Both
were read on 2026-12-10. A rule is matched against the name the payload
carries, so a rule for a plain name keeps matching; a tool that a later release
qualifies gets the policy's default until a rule names it as it now comes.

While a hook decides. In Code Mode a cell can go on while a PreToolUse hook is
still deciding about a nested `exec_command` or `apply_patch` call. Since #66517
(merged 2026-12-09, read 2026-12-10) the model is not sent that call's
arguments in the meantime, and a denial puts the hook's reason in the tool's
output without the blocked input: the refusal text written here is what the
model reads in the call's place.

What this module answers
------------------------
Codex reads the answer from stdout when the hook exits with code 0, against a
closed schema: one key it does not know makes the hook "failed", and a failed
hook lets the call run unless the entry has "onFailure": "block" (Codex
0.173.0 and later). So each answer holds exactly the keys recorded for it.

PreToolUse         allow: nothing at all, so Codex's own sandbox and approval rules still apply.
                   block: {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision":
                   "deny", "permissionDecisionReason": TEXT}}. The text is the neutral reason and its ref.
                   ask: Codex reads a hook's "ask" as a failed hook and runs the call, so a call the
                   policy asks a person about is REFUSED here, and stderr says that Codex cannot ask.
PermissionRequest  block: {"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision":
                   {"behavior": "deny", "message": TEXT}}}. allow and ask: nothing, so Codex shows the
                   prompt it was about to show; that prompt is the person being asked. Never "allow",
                   which would take the prompt away. `hook install codex` does not add this event:
                   every call it carries has passed PreToolUse, and it has no id to tell the two
                   apart by, so the call would be counted twice. The answer is here for an entry
                   written by hand.
PostToolUse        a result that is let through: nothing, or with a finding at or above
                   injection.warn_severity {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                   "additionalContext": the notice}}. A blocked result: {"decision": "block", "reason":
                   TEXT}, which makes Codex put that text in the result's place. Codex cannot be given
                   another result in its place, so a result that the policy would pass on with its
                   secrets replaced (secrets.in_results "redact") is withheld whole, and MCP content is
                   not cleaned of terminal escapes as it is for Claude Code.
SessionStart       nothing on stdout (Codex would read text there as context for the model). A
                   session that cannot be started says why on stderr; its calls are then refused one
                   by one.
an event that      exit code 2 with the generic text on stderr, which is how Codex blocks a call,
cannot be named    replaces a result and refuses a prompt, whatever the event was.

Failing closed
--------------
Whatever goes wrong inside the hook is one of the refusals above. What goes
wrong outside it (the hook cannot start, crashes, or runs past its timeout)
is Codex's to decide: see "Codex CLI" in SECURITY.md.
"""

from __future__ import annotations

import re
import shlex
import sys
from dataclasses import dataclass
from typing import Any

from . import commands, hosts
from .firewall import APPROVAL_UNAVAILABLE, MAX_CALL_ID_CHARS, Decision, Firewall
from .hosts import HookAnswer, MalformedEvent, PassedEvent
from .policy import RULE_SECRETS_IN_RESULTS
from .textutil import printable

HOST = hosts.HOSTS["codex"]

PRE_TOOL_USE = "PreToolUse"
PERMISSION_REQUEST = "PermissionRequest"
POST_TOOL_USE = "PostToolUse"
SESSION_START = "SessionStart"
EVENTS = (PRE_TOOL_USE, PERMISSION_REQUEST, POST_TOOL_USE, SESSION_START)
# The other events of Codex's hooks page (https://learn.chatgpt.com/docs/hooks, read 2026-12-11; it moved there
# from developers.openai.com): none is a tool call. Exit 2 blocks UserPromptSubmit, Stop and SubagentStop, so a
# hook entry wired to one of them by mistake would block every prompt or stop: they pass, with an audit note.
PASSED_EVENTS = ("SessionEnd", "SubagentStart", "SubagentStop", "UserPromptSubmit", "PreModelRequest",
                 "PostModelRequest", "PreCompact", "PostCompact", "Stop", "Interrupt")
# The events that carry a call which has not been made yet.
CALL_EVENTS = (PRE_TOOL_USE, PERMISSION_REQUEST)

# Codex's exit codes: 0 reads stdout as the answer; 2 with a reason on stderr blocks. Any other code, and
# 2 with nothing on stderr, is a failed hook.
EXIT_OK = 0
EXIT_BLOCK = 2
# How long the hook may take over one event before it refuses it (hosts.Adapter.deadline_seconds): the rule for a
# hook given 60 seconds (codex_config.HOOK_TIMEOUT_SECONDS), as Claude Code's is.
DEADLINE_SECONDS = 45.0

# Codex's names for its own tools in a hook's input (hooks guide, "Tool coverage").
SHELL_TOOL = "Bash"
PATCH_TOOL = "apply_patch"
# The one key of the shell tool's and the patch tool's input, and what PermissionRequest may add to it.
COMMAND_KEY = "command"
DESCRIPTION_KEY = "description"
# The argument the policy is given the files of a patch in.
PATHS_ARGUMENT = "paths"

# SessionStart sources that start a session with an empty context, and all the sources Codex documents.
NEW_SESSION_SOURCES = ("startup", "clear")
SESSION_SOURCES = ("startup", "resume", "clear", "compact", "fork")

MAX_TOOL_NAME_CHARS = 512
MAX_CWD_CHARS = 4096
MAX_SOURCE_CHARS = 64
# A patch: how many files it may name, and how long one name may be. More is refused, not cut short.
MAX_PATCH_FILES = 1000
MAX_PATCH_PATH_CHARS = 4096

# Why a call the policy asks about is refused (at most 100 characters reach the audit record).
NO_PROMPT = "Codex cannot ask a person from a hook: it runs a call whose hook answers \"ask\""

# The patch format's own lines. Every one starts at the first column.
_BEGIN_PATCH = "*** Begin Patch"
_END_PATCH = "*** End Patch"
_END_OF_FILE = "*** End of File"
_ADD_FILE = "*** Add File: "
_DELETE_FILE = "*** Delete File: "
_UPDATE_FILE = "*** Update File: "
_MOVE_TO = "*** Move to: "
# A line that may follow the first: the patch is for an environment of that name. It is refused.
_ENVIRONMENT_ID = "*** Environment ID:"
# The words of those lines, in lower case: a line that holds one anywhere but where the format puts it
# is not read as a line of a file's text.
_MARKER_WORDS = ("begin patch", "end patch", "end of file", "add file", "delete file", "update file", "move to",
                 "environment id")
# The signs a URI's scheme may hold after its first letter (RFC 3986).
_SCHEME_SIGNS = "+.-"


class Unjudgeable(ValueError):
    """A call whose arguments are not in the shape recorded for its tool, or a patch that cannot be read."""


@dataclass(frozen=True)
class PatchedFile:
    """One file of a patch: what happens to it ("add", "update", "delete"), and where an update moves it."""

    kind: str
    path: str
    moved_to: str | None = None


# ---- reading an event ------------------------------------------------------------------------------

def read_event(data: bytes) -> dict[str, Any]:
    """One Codex hook event in the shared shape (hosts.py); MalformedEvent for what cannot be read with certainty.

    The fields are checked here; the tool's arguments are read when the call
    is judged (judged_arguments), so that a refusal of them is recorded with
    the session and the tool it belongs to.
    """
    event = hosts.read_object(data, events=EVENTS)
    name = event.get("hook_event_name")
    if not isinstance(name, str) or not name:
        raise MalformedEvent("the event has no hook_event_name")
    if name in PASSED_EVENTS:
        session = event.get("session_id")
        raise PassedEvent(name, session if isinstance(session, str) and len(session) <= 200 else None)
    if name not in EVENTS:
        # Nothing passes because this hook does not know it: the entry was written for an event it
        # does not answer, or a newer Codex has an event this version has not read.
        raise MalformedEvent(f"this hook does not answer Codex's {printable(name, limit=60)} events")
    read: dict[str, Any] = {"hook_event_name": name, "session_id": hosts.session_field(event, "session_id", name)}
    cwd = event.get("cwd")
    if not isinstance(cwd, str) or len(cwd) > MAX_CWD_CHARS or "\x00" in cwd:
        raise MalformedEvent(f"cwd must be text of at most {MAX_CWD_CHARS} characters", name)
    read["cwd"] = cwd
    if name == SESSION_START:
        read["source"] = hosts.text_field(event, "source", MAX_SOURCE_CHARS, name)
        return read
    read["tool_name"] = hosts.text_field(event, "tool_name", MAX_TOOL_NAME_CHARS, name)
    if name != PERMISSION_REQUEST:
        # PermissionRequest has no id in Codex's schema; the other two always have one.
        read["tool_use_id"] = hosts.text_field(event, "tool_use_id", MAX_CALL_ID_CHARS, name)
    if "tool_input" not in event:
        raise MalformedEvent("the event has no tool_input", name)
    read["tool_input"] = event["tool_input"]
    if name == POST_TOOL_USE:
        if "tool_response" not in event:
            raise MalformedEvent("the event has no tool_response", name)
        read["tool_response"] = event["tool_response"]
    return read


# Programs that read commands or code typed into them when they are given no script or command text (Codex's
# write_stdin sends that text later, without a PreToolUse event: its documentation, read 2026-12-15).
_INTERACTIVE_PROGRAMS = frozenset({
    "bash", "sh", "dash", "zsh", "ksh", "fish", "nu", "elvish", "pwsh", "powershell", "cmd", "python", "python3",
    "py", "pypy", "pypy3", "ipython", "node", "deno", "bun", "ruby", "irb", "perl", "php", "lua", "luajit", "julia",
    "r", "ghci", "tclsh", "wish", "psql", "mysql", "mariadb", "sqlite3", "duckdb", "mongosh", "redis-cli",
    "osascript", "jshell", "scala", "clojure", "sbcl", "guile", "racket", "erl", "iex", "ssh", "telnet", "nc",
})
# Words after which such a program does not wait for typed input: it runs a text given here, or prints and ends.
_NOT_INTERACTIVE = frozenset({
    "-c", "-e", "-m", "-r", "-p", "-f", "-x", "--command", "--eval", "--print", "--file", "--execute", "--version",
    "-v", "-V", "--help", "-h", "-command", "-encodedcommand", "-file", "-version", "-help", "/c", "/k", "-noninteractive",
})
_VERSIONED_PYTHON = re.compile(r"python\d+(?:\.\d+)?")


def _waits_for_typed_input(command: str) -> bool:
    """Whether a shell command only starts a shell, an interpreter, a database client or a remote session with no
    script or command text: "bash", "python3 -i", "psql", "ssh host". Not when anything is piped into it or it
    is one of several commands (the command reader judges those), nor when it is given a file to run."""
    if any(mark in command for mark in "|;&<>\n`$("):
        return False
    try:
        words = shlex.split(command)
    except ValueError:
        return False
    while words and (words[0] in ("exec", "command", "env", "nohup", "sudo") or re.fullmatch(r"\w+=\S*", words[0])):
        words = words[1:]
    if not words:
        return False
    program = re.split(r"[\\/]", words[0])[-1].lower().removesuffix(".exe")
    if program not in _INTERACTIVE_PROGRAMS and not _VERSIONED_PYTHON.fullmatch(program):
        return False
    rest = words[1:]
    if any(word.lower() in _NOT_INTERACTIVE or word.lower().startswith(("--command=", "--eval=")) for word in rest):
        return False
    if program in ("ssh", "telnet", "nc", "psql", "mysql", "mariadb", "mongosh", "redis-cli"):
        return True  # a host or database name is no script: a session waits for what is typed
    if program in ("sqlite3", "duckdb"):
        return sum(not word.startswith("-") for word in rest) <= 1  # a database file and no SQL text
    return all(word.startswith("-") for word in rest)  # "python3 -i", "bash -l"; a script file is read


def judged_arguments(event: dict[str, Any]) -> dict[str, Any]:
    """The arguments the policy judges for the call of an event, by the tool's recorded shape. Unjudgeable otherwise."""
    tool, given = event["tool_name"], event["tool_input"]
    if tool in (SHELL_TOOL, PATCH_TOOL):
        command = _only_the_command(tool, given, event["hook_event_name"])
        if tool == SHELL_TOOL:
            if _BEGIN_PATCH in command:
                raise Unjudgeable("the shell command holds a patch (\"*** Begin Patch\"), and nothing records "
                                  "whether Codex applies it as one: its files could not be judged")
            if _waits_for_typed_input(command):
                raise Unjudgeable("it starts a shell or an interpreter that waits for typed input, and Codex sends "
                                  "that input later with write_stdin, which runs no hook: what it would run could "
                                  "not be judged")
            return {COMMAND_KEY: command}
        paths: list[str] = []
        for patched in patched_files(command):
            paths.append(_from_folder(patched.path, event["cwd"]))
            if patched.moved_to is not None:
                paths.append(_from_folder(patched.moved_to, event["cwd"]))
        return {COMMAND_KEY: command, PATHS_ARGUMENT: paths}
    if not isinstance(given, dict):
        what = "the raw text of arguments that were not valid JSON" if isinstance(given, str) else "no JSON object"
        raise Unjudgeable(f"the arguments of {printable(tool, limit=80)} are {what}")
    return given


def _platform() -> str:
    """The system the hook runs on, which is the one Codex runs its shell tool on."""
    return sys.platform


def shell_readers(event: dict[str, Any]) -> tuple[str, ...]:
    """The shells that may run the command of an event: on Windows every one the reader knows.

    Codex names its shell tool "Bash" on every system, and nothing that was
    read says which shell runs it on Windows. "Remove-Item ~\\.codex\\hooks.json"
    is an ordinary line to Bash's reader, which drops the backslashes, and
    removes the hooks in PowerShell. Elsewhere the tool runs a POSIX shell,
    and the rule's own reader is the one.
    """
    if event.get("tool_name") == SHELL_TOOL and _platform() == "win32":
        return commands.READERS
    return ()


def _only_the_command(tool: str, given: Any, event_name: str) -> str:
    """The text of {"command": TEXT}; a PermissionRequest may add a description, which is not judged."""
    allowed = {COMMAND_KEY, DESCRIPTION_KEY} if event_name == PERMISSION_REQUEST else {COMMAND_KEY}
    if not isinstance(given, dict) or not isinstance(given.get(COMMAND_KEY), str) or set(given) - allowed:
        raise Unjudgeable(f"the input of {tool} is not the one text \"command\" that Codex is recorded to send")
    return given[COMMAND_KEY]


def _from_folder(path: str, cwd: str) -> str:
    """A file of a patch as a full path: joined to the event's cwd, unless it is one already or cwd is none.

    Codex joins each name to the folder it applies the patch in
    (`hunk.resolve_path(cwd)` and, for a move, `cwd.join(dest)` in lib.rs),
    and a full path stays what it is. A path that starts at a root or a
    drive is left as written, and so is every path when the event's cwd is
    not a full path itself: the policy then judges the text it was given.
    A name that starts with "~" never comes here (_patch_path).
    """
    if path.startswith(("/", "\\")) or path[1:2] == ":":
        return path
    if not (cwd.startswith(("/", "\\")) or cwd[1:3] in (":\\", ":/")):
        return path
    return cwd.rstrip("/\\") + "/" + path


def patched_files(patch: str) -> list[PatchedFile]:
    """Every file a patch adds, updates, deletes or moves, read from the patch format's own lines. Unjudgeable
    for a patch that is not exactly in that format.

        *** Begin Patch
        *** Add File: PATH        then lines that start with "+"
        *** Delete File: PATH
        *** Update File: PATH     then, optionally and at once, *** Move to: PATH; then lines that
                                  start with " ", "+", "-" or "@@", empty lines, and *** End of File
        *** End Patch

    Held to Codex's own parser at the tag rust-v0.173.0, read on 2026-12-03
    in codex-rs/apply-patch/src: parser.rs (the grammar at its top, the
    lines' texts, the envelope), streaming_parser.rs (the lines, mode by
    mode), lib.rs and invocation.rs (how a name becomes a file); parser.rs
    word for word, of the other three the expressions that decide each point
    below. Those four lines are the only ones that name a file, and they
    are matched with their capitals. A line ends at "\\n", and one "\\r" before it is dropped.

    Strict where that parser is forgiving, because what is read here
    decides which files are judged. Codex also applies, and this refuses:

    * blank text before the first line and blanks around the envelope's two
      lines (it trims the text and both lines);
    * a here-document around the patch ("<<EOF", "<<'EOF'" or '<<"EOF"' as
      the first line and a last line that ends with EOF);
    * a header behind blanks. After the first line, an added file's lines or
      a deleted file, Codex trims a line before it looks for a header, so
      "  *** Delete File: x" deletes x there; inside an updated file it
      trims the end only, and the same line is that file's text. Here a
      line that holds one of the format's own words after "***" anywhere
      but at its first column, in any case, is refused in every place;
    * blanks at the end of a header or of a move (Codex drops them);
    * "*** Environment ID: NAME" after the first line: a patch for another
      environment, whose files nothing in the hook's input places.

    What this takes and Codex refuses is harmless, since Codex reads the
    whole patch before it writes anything: an updated file with no lines,
    "@@" with other text straight after it. A patch that Codex reads may
    still fail half-way, with its earlier files written; every file was
    judged before the first.

    Bounded: MAX_PATCH_FILES files, MAX_PATCH_PATH_CHARS characters a name.
    """
    lines = [line[:-1] if line.endswith("\r") else line for line in patch.split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    if len(lines) < 2 or lines[0] != _BEGIN_PATCH or lines[-1] != _END_PATCH:
        raise Unjudgeable("the patch does not begin with \"*** Begin Patch\" and end with \"*** End Patch\"")
    files: list[PatchedFile] = []
    kind = None  # of the file whose lines are being read
    may_move = False
    for number, line in enumerate(lines[1:-1], start=2):
        header = _file_header(line)
        if header is not None:
            if len(files) >= MAX_PATCH_FILES:
                raise Unjudgeable(f"the patch names more than {MAX_PATCH_FILES} files")
            kind = header[0]
            files.append(PatchedFile(kind, _patch_path(header[1], number)))
            may_move = kind == "update"
            continue
        if line.startswith(_MOVE_TO):
            if not may_move:
                raise Unjudgeable(f"line {number} of the patch moves a file where the format has no move")
            files[-1] = PatchedFile("update", files[-1].path, _patch_path(line[len(_MOVE_TO):], number))
            may_move = False
            continue
        may_move = False
        if line.strip().startswith(_ENVIRONMENT_ID):
            raise Unjudgeable(f"line {number} of the patch names an environment (\"*** Environment ID:\"), and "
                              "nothing says where the files of such a patch are")
        if _names_a_marker(line) and not (kind == "update" and line == _END_OF_FILE):
            raise Unjudgeable(f"line {number} of the patch holds one of the format's own lines where it has none")
        if kind == "add" and line.startswith("+"):
            continue
        if kind == "update" and (not line or line[0] in " +-" or line.startswith("@@") or line == _END_OF_FILE):
            continue
        raise Unjudgeable(f"line {number} of the patch is not a line the format has there")
    if not files:
        raise Unjudgeable("the patch names no file")
    return files


def _file_header(line: str) -> tuple[str, str] | None:
    for kind, start in (("add", _ADD_FILE), ("delete", _DELETE_FILE), ("update", _UPDATE_FILE)):
        if line.startswith(start):
            return kind, line[len(start):]
    return None


def _patch_path(path: str, number: int) -> str:
    """A file's name from one of the patch's lines, when it is a name to judge: not empty, no blank at either
    end, no control character, not longer than MAX_PATCH_PATH_CHARS, and a plain path.

    Codex joins the name to a folder with a function of another crate
    (PathUri::join), which was not read, and nothing in the crate that was
    read expands "~". A name that starts with "~" or with a URI's scheme
    ("file:", "name://") could be judged as one file and written as
    another, so it is refused. One letter before a colon is a drive.
    """
    if (not path or path != path.strip() or len(path) > MAX_PATCH_PATH_CHARS
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in path)):
        raise Unjudgeable(f"line {number} of the patch names a file that cannot be read with certainty")
    if path.startswith("~") or _starts_with_a_scheme(path):
        raise Unjudgeable(f"line {number} of the patch names a file with \"~\" or a URI's scheme at its start, "
                          "which Codex is not recorded to read as a plain path")
    return path


def _starts_with_a_scheme(path: str) -> bool:
    """Whether a name starts as a URI does: a letter, then letters, digits, "+", "." or "-", then a colon."""
    scheme, colon, _ = path.partition(":")
    return (bool(colon) and len(scheme) > 1 and scheme.isascii() and scheme[0].isalpha()
            and all(ch.isalnum() or ch in _SCHEME_SIGNS for ch in scheme))


def _names_a_marker(line: str) -> bool:
    """Whether a line holds "***" and one of the format's own words at its start, blanks and its first sign aside.

    "+*** Add File: x" inside an added file is that file's text. The same
    words after a blank, after nothing, or after another sign are a line no
    reader should have to guess about.
    """
    text = line.strip()
    if not text.startswith("***"):
        return False
    return text[3:].lstrip().lower().startswith(_MARKER_WORDS)


# ---- the events ------------------------------------------------------------------------------------

def _judged(firewall: Firewall, event: dict[str, Any]) -> tuple[dict[str, Any], Decision | None]:
    """The event with the arguments the policy judges in place of Codex's input; or the refusal, when the
    input is not in the shape recorded for its tool."""
    try:
        return {**event, "tool_input": judged_arguments(event)}, None
    except Unjudgeable as exc:
        shown = {**event, "tool_input": {}}
        return shown, hosts.refuse_call(firewall, shown, f"the call could not be read with certainty: {exc}")


def _pre_tool_use(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    event, decision = _judged(firewall, event)
    if decision is None:  # a refusal is a Decision that is false: never `or`
        decision = hosts.judge_call(firewall, event, why_nobody_is_asked=NO_PROMPT)
    if decision.allowed:
        return HookAnswer()  # nothing: Codex's own sandbox and approval rules decide the rest
    told = ""
    if decision.approval == APPROVAL_UNAVAILABLE:
        told = (f"agent-sentinel: the policy asks a person to approve this call, and Codex cannot ask a person "
                f"from a hook, so the call was refused (ref {decision.ref}). To see which rule asked: "
                f"agent-sentinel explain <audit log> --ref {decision.ref}")
    return HookAnswer(_denied_call(hosts.blocked_text(decision.public_reason)), EXIT_OK, told)


def _permission_request(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    """Codex is about to ask the user to approve a call: refuse what the policy blocks, and let the prompt show.

    An "ask" is left to that prompt (why_nobody_is_asked None): here a
    person IS asked. The hook does not learn the answer, as in Claude Code.
    """
    event, decision = _judged(firewall, event)
    if decision is None:
        decision = hosts.judge_call(firewall, event, why_nobody_is_asked=None)
    if decision.allowed or decision.pending:
        return HookAnswer()
    return HookAnswer(_denied_request(hosts.blocked_text(decision.public_reason)))


def _post_tool_use(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    try:
        event = {**event, "tool_input": judged_arguments(event)}
    except Unjudgeable:
        # The call was refused before it ran, or its hook did not run: the output is scanned all the same,
        # as the output of a call with no arguments, which gives it every label its rule could give.
        event = {**event, "tool_input": {}}
    checked = hosts.judge_result(firewall, event)
    decision = checked.decision
    if decision.allowed and decision.redacted:
        # The policy would pass the result on with its secrets replaced. Codex takes no other result in
        # its place, only a text instead of it: the result is withheld whole.
        decision = hosts.refuse_result(
            firewall, event, "the result holds what looks like a secret, and Codex cannot be given a copy with it "
                             "replaced (secrets.in_results is \"redact\"), so the whole result was withheld",
            RULE_SECRETS_IN_RESULTS)
    if decision.allowed:
        if not decision.notice:
            return HookAnswer()
        return HookAnswer({"hookSpecificOutput": {"hookEventName": POST_TOOL_USE,
                                                  "additionalContext": decision.notice}})
    return HookAnswer(_withheld_result(hosts.blocked_text(decision.public_reason)))


def _session_start(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    # A source Codex does not document starts nothing anew: the session keeps what state it has (a missing
    # file means every flow mark is set), and the record says what was sent.
    written = hosts.begin_session(firewall, event, HOST.title, new=event["source"] in NEW_SESSION_SOURCES)
    if not written and firewall.audit_required:
        return _session_problem("agent-sentinel: the audit log cannot be written, and --audit-required is set: "
                                "every tool call will be blocked until it can be.")
    return HookAnswer()


# ---- the answers -----------------------------------------------------------------------------------

def _denied_call(text: str) -> dict[str, Any]:
    """PreToolUse: the deny form of the hooks guide, and no key more (the schema is closed)."""
    return {"hookSpecificOutput": {"hookEventName": PRE_TOOL_USE, "permissionDecision": "deny",
                                   "permissionDecisionReason": text}}


def _denied_request(text: str) -> dict[str, Any]:
    """PermissionRequest: the deny form of the hooks guide."""
    return {"hookSpecificOutput": {"hookEventName": PERMISSION_REQUEST,
                                   "decision": {"behavior": "deny", "message": text}}}


def _withheld_result(text: str) -> dict[str, Any]:
    """PostToolUse: Codex puts the reason in the result's place and goes on from it."""
    return {"decision": "block", "reason": text}


def failed_answer(event_name: str | None, ref: str) -> HookAnswer:
    """The answer when the hook could not do its work: the refusal of that event, with a generic text and the ref.

    An event whose name is not known, or is none this hook answers, may be a
    call that has not been made: exit code 2 with the text on stderr, which
    Codex reads as a block for a call, a result and a prompt alike. A
    SessionStart cannot be refused and is told nothing.
    """
    if event_name in CALL_EVENTS:
        text = hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_CALL, ref))
        return HookAnswer(_denied_call(text) if event_name == PRE_TOOL_USE else _denied_request(text))
    if event_name == POST_TOOL_USE:
        return HookAnswer(_withheld_result(hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_OUTPUT, ref))))
    if event_name == SESSION_START:
        return _session_problem("agent-sentinel: the session could not be started "
                                f"(ref {ref}): see the audit log. Its tool calls will be refused.")
    text = hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_CALL, ref))
    return HookAnswer(None, EXIT_BLOCK, text)


def _session_problem(text: str) -> HookAnswer:
    """A session start the hook cannot serve: said on stderr, with exit code 0 and nothing on stdout.

    Codex adds what a SessionStart hook prints on stdout to the model's
    context, and nothing records what another exit code does there. The
    protection does not rest on this answer: every call of the session is
    refused when it comes.
    """
    return HookAnswer(None, EXIT_OK, text)


def _policy_changed(event_name: str, ref: str, told: str) -> HookAnswer:
    """The refusal of an event because the policy file changed: generic for the agent, plain on stderr."""
    answer = failed_answer(event_name, ref)
    return HookAnswer(answer.output, answer.exit_code, answer.message or told)


ADAPTER = hosts.Adapter(
    host=HOST,
    read_event=read_event,
    handlers={
        PRE_TOOL_USE: _pre_tool_use,
        PERMISSION_REQUEST: _permission_request,
        POST_TOOL_USE: _post_tool_use,
        SESSION_START: _session_start,
    },
    failed=failed_answer,
    session_problem=_session_problem,
    session_start=SESSION_START,
    policy_changed=_policy_changed,
    exit_block=EXIT_BLOCK,
    shell_readers=shell_readers,
    deadline_seconds=DEADLINE_SECONDS,
)


def answer_event(data: bytes, settings: hosts.HookSettings) -> HookAnswer:
    """The answer to one Codex hook event: the raw bytes from stdin (hosts.answer_event with this adapter)."""
    return hosts.answer_event(ADAPTER, data, settings)
