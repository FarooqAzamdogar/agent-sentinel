"""Ways the proxy asks a person to approve a call that the policy says "ask" for.

    agent-sentinel proxy --policy p.json --approve-with dialog --approve-with command:C:\\tools\\approve.cmd -- ...

A tool rule with action "ask" holds a call until a person approves it. The
proxy cannot ask inside the conversation: the agent reads the conversation,
and an answer typed there could come from the agent itself. So it asks
outside it, through one of these backends (proxy --approve-with, which can be
repeated; for each call the first backend that can ask at that moment is used):

* "dialog": a window on this machine's desktop. On Windows a message box
  (MessageBoxTimeoutW through ctypes, always on top, "Cancel" the default);
  on macOS osascript's `display dialog`; on Linux zenity, when it is installed
  and a display is set. Elsewhere it cannot ask. kdialog is not used: its
  command line cannot make "refuse" the default button, so a stray Enter
  would approve. An approval that comes within MIN_SECONDS_TO_APPROVE of
  the dialog opening is refused: it can only be keys typed for another
  window (Tab moves the focus to the approving button, Enter presses it).
* "command:<program>": the operator's own program. It gets the request as one
  line of JSON on its standard input (see ApprovalRequest.as_json) and
  approves only by exiting with code 0 after printing exactly "approve". It is
  started without a shell and without arguments, in its own folder. It is
  not held to MIN_SECONDS_TO_APPROVE: the program is the operator's own and
  may be an automated check that answers in a moment, and one that means to
  approve everything would only wait the time out. The proxy records how
  long each answer took instead (the audit record's "answer_seconds"), and
  `report` counts the approvals that came sooner than that.
* "elicitation": a form the MCP client shows its user (elicitation/create),
  used only when the client declared that it can show one. The proxy sends
  the question and reads the answer itself (mcp_proxy.py); this module builds
  the question and reads the answer.

Whatever shows the question decides the call (zenity approves by exiting
with code 0). So none of it is taken from a place the agent's own tools could
write to, and they can write wherever the user can. zenity is looked for
once, when it is first needed (the proxy asks as it starts whether the dialog
can be shown), and run from then on by the full path found then; it is used
only when nobody but root could have put it there or could replace it
(`plantable` has the exact rule) and the proxy does not itself run as root,
and when there is no such zenity the dialog cannot ask. osascript is run by
its full path in the system's own folder, and user32 is loaded from the
Windows system folder only. A command approver is the operator's own choice
and is not held to that rule, but its program is found once, when the proxy
starts, and never in the current folder; and it is started in its own folder
rather than in the proxy's, which is often a project the agent writes to, so
that what it starts by a relative path, or cmd.exe by a bare name, is not
taken from there.

Whatever the backend, only an explicit yes approves. A timeout, an error, a
window that is closed, or an answer in any other form refuses the call. The
audit log tells the two kinds of refusal apart (Answer.asked): a person or
program said no or did not answer in time, or nobody could be asked because
the backend failed.

What the person is shown: the tool and every argument, quoted as JSON and
passed through `printable`. Of a long value the start and the end are shown,
with a note between them that says how many characters were left out: a long
body cannot push a "bcc" argument out of sight, and a command cannot be
padded until its last words fall past a cut. What lies between is not shown,
so the question also carries a digest of the exact call (the start of the
SHA-256 of the tool's name and the arguments: session_limits.approval_digest),
and the audit record of the answer carries the same digest and the name of
the backend that asked. A call with more arguments than fit on a screen is
refused instead of asked about (NotShowable).

The agent must never be able to approve its own call. No backend reads
anything the agent can write: a dialog and a program answer on this machine,
and an elicitation is answered by the client, whose answer the proxy matches
by a random id that is never sent to the server (mcp_proxy refuses server
requests whose id could be confused with one). What the agent wrote is
only ever shown, as quoted and escaped data.
"""

from __future__ import annotations

import json
import os
import posixpath
import signal
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Union

from .textutil import printable, printable_ends

DIALOG = "dialog"
ELICITATION = "elicitation"
COMMAND = "command"
COMMAND_PREFIX = "command:"

# What a person can be asked to read. A call with more arguments is refused, not shown in part.
MAX_SHOWN_ARGUMENTS = 20
# A name or a value is shown whole up to this many characters, as JSON writes it. Of a longer one this many
# are shown too: half from its start and half from its end, with how much was left out between them
# (textutil.printable_ends).
MAX_SHOWN_NAME_CHARS = 80
MAX_SHOWN_VALUE_CHARS = 200
# The session's marks and the call's destinations: how many are shown, and how long each may be (the end
# of a long one is shown as well as its start: the end of a host's name says whose it is).
MAX_SHOWN_CONTEXT = 10
MAX_SHOWN_CONTEXT_CHARS = 160
# The digest of the call: the firewall gives 16 hex characters; no more than a whole SHA-256 is ever shown.
MAX_SHOWN_DIGEST_CHARS = 64

# A command approver approves by printing this word on its own (one line end allowed).
APPROVE_OUTPUTS = (b"approve", b"approve\n", b"approve\r\n")
# The version of the JSON a command approver reads, in case it ever changes.
COMMAND_INPUT_VERSION = 1
# How long a dialog program or command may outlive the timeout before it is stopped.
_GRACE_SECONDS = 5

# The ids of the proxy's own elicitation requests begin with this, followed by
# 32 random hex digits. The proxy refuses a server request whose id begins the
# same way, so an answer from the client can never be mistaken for another.
APPROVAL_ID_PREFIX = "agent-sentinel-approval-"
# The protocol revisions that have form elicitation, and the one where a request names its mode.
ELICITATION_VERSIONS = ("2025-06-18", "2025-11-25")
_MODE_VERSIONS = ("2025-11-25",)
APPROVE_FIELD = "approve"

# A dialog answered "allow" sooner than this after it opened is refused. A box
# that appears while the person types elsewhere can get the keystrokes meant
# for the editor, and standard dialog keys then approve: Tab moves the focus
# (and with it the default) from Cancel to OK, and Enter presses OK.
# Accepting a completion with Tab and then starting a new line is exactly that.
# Nobody reads a call and decides about it this fast. Counted from when the
# dialog was asked for, which can be a moment before it shows (keys typed in
# that moment wait for it), so this is more than a quick reader would need.
MIN_SECONDS_TO_APPROVE = 3.0

# Windows message box flags and answers (winuser.h). OK/Cancel rather than
# Yes/No: in a Yes/No box the letter "y" presses Yes. Cancel is the default
# button, so Enter, Space and Esc refuse; Tab then Enter would press OK, which
# MIN_SECONDS_TO_APPROVE guards against. The box is always on top, so it is
# seen, but it does not ask to be brought to the foreground (MB_SETFOREGROUND),
# so that it takes the keyboard from the person only when Windows lets it.
_MB_OKCANCEL = 0x1
_MB_ICONWARNING = 0x30
_MB_DEFBUTTON2 = 0x100
_MB_TOPMOST = 0x40000
_IDOK = 1
_IDCANCEL = 2
_MB_TIMEDOUT = 32000  # what MessageBoxTimeoutW returns when nobody answered in time

# user32 is loaded from the Windows system folder and from nowhere else (LOAD_LIBRARY_SEARCH_SYSTEM32):
# never from the folder of the Python that runs the proxy, which may be a virtual environment in a project.
_LOAD_FROM_SYSTEM32_ONLY = 0x800

# The program that shows the dialog on Linux, and the bounds of the search for it (find_dialog_program).
ZENITY = "zenity"
MAX_PATH_FOLDERS = 64  # the folders of PATH that are looked in
MAX_LINKS_FOLLOWED = 16  # the symbolic links on the way to one program
MAX_PARTS_LOOKED_AT = 128  # the folders, links and files looked at on the way to one program
MAX_SKIPPED_NAMED = 3  # the programs passed over that the reason names; the rest are counted
_ROOT_USER = 0
_GROUP_OR_OTHERS_MAY_WRITE = stat.S_IWGRP | stat.S_IWOTH

# osascript by its full path, in the system's own folder: it is never looked up on PATH.
_OSASCRIPT = "/usr/bin/osascript"
# Runs osascript's display dialog with the text and title as arguments, never
# as part of the script, so nothing in them can be read as AppleScript.
_OSASCRIPT_LINES = (
    "on run argv",
    'display dialog (item 1 of argv) with title (item 2 of argv) buttons {"Refuse", "Allow"} '
    'default button "Refuse" cancel button "Refuse" with icon caution giving up after ((item 3 of argv) as integer)',
    "end run",
)
_OSASCRIPT_ALLOWED = b"button returned:Allow, gave up:false"

# Runs a program: (argv, standard input, timeout in seconds, cwd=the folder to start it in, when it is
# not to be the proxy's own) -> (exit code, or None after a timeout, standard output, standard error).
# Injected in tests.
Runner = Callable[..., "tuple[int | None, bytes, bytes]"]


class NotShowable(ValueError):
    """The call cannot be shown to a person in full, so nobody is asked and the call is refused."""


@dataclass(frozen=True)
class ApprovalRequest:
    """One call waiting for a person's answer.

    tool:      what the policy checked: a tool's name, or "resources/read" / "prompts/get".
    arguments: its arguments, as the agent wrote them.
    reason:    why the policy asks (operator text: it names the rule). Shown by
               the dialog and given to a command, never put in an elicitation,
               which a client might let the model read.
    ref:       the reference the agent is shown if the call is refused, also in the audit log.
    server:    the server's name (proxy --name), if it has one.
    method:    the MCP request held, when it is not what `tool` suggests: a
               resources/subscribe is checked as "resources/read", but it asks
               for updates for as long as the session lasts.
    marks:     what the session has read, "untrusted (from 'fetch')" (Firewall.approval_context).
               Shown by the dialog and given to a command. An elicitation,
               which a client might let the model read, lists their labels
               only ("untrusted"), not the tools and servers that set them.
    destinations: where the call would send data, as the url, email and path
               matchers read its arguments. Shown everywhere.
    digest:    the digest of the call, as the firewall worked it out from the
               tool and the arguments it checked (Decision.call_digest). Shown
               everywhere, and recorded with the answer. The proxy asks about
               no call without one.
    """

    tool: str
    arguments: dict[str, Any]
    reason: str
    ref: str
    server: str | None = None
    method: str | None = None
    marks: tuple[str, ...] = ()
    destinations: tuple[str, ...] = ()
    digest: str = ""

    def as_json(self, timeout: float) -> dict[str, Any]:
        """What a command approver reads on its standard input (one line of JSON, ASCII only).

        "marks" and "destinations" (lists of texts, added in 0.6) are there only when they list something,
        and "digest" (text, added in 0.6.1) only when the request has one, as every request of the proxy has.
        """
        data: dict[str, Any] = {
            "version": COMMAND_INPUT_VERSION,
            "server": self.server,
            "method": self.method,
            "tool": self.tool,
            "arguments": self.arguments,
            "reason": self.reason,
            "ref": self.ref,
            "timeout_seconds": _whole_seconds(timeout),
        }
        for key, entries in (("marks", self.marks), ("destinations", self.destinations)):
            if entries:
                data[key] = [printable_ends(entry, limit=MAX_SHOWN_CONTEXT_CHARS)
                             for entry in entries[:MAX_SHOWN_CONTEXT]]
        if self.digest:
            data["digest"] = _shown_digest(self.digest)
        return data


@dataclass(frozen=True)
class Answer:
    """What came back. Only `approved is True` lets the call through; `detail` is for the audit log.

    `asked` is False when nobody was asked after all: the dialog could not be
    shown, the client answered the form with an error. The audit log then
    says nobody could be asked (approval "unavailable"), not that a person
    said no or let the time run out (approval "refused").

    `timed_out` is True when the time ran out with no answer (since 0.62): no
    time to answer is recorded for it, though the approver's own clock and
    the proxy's may run out in either order.
    """

    approved: bool
    detail: str
    asked: bool = True
    timed_out: bool = False


def _whole_seconds(timeout: float) -> int:
    """The time a program or a dialog is given, in whole seconds: never more than is left."""
    return max(1, int(timeout))


def _seconds(timeout: float) -> str:
    """A timeout as a person reads it: "1 second", "120 seconds". Rounded: the proxy passes the time left
    (1.998 of a 2-second timeout), which a floor would show as 1 where the clock reads finer than Windows'."""
    count = max(1, round(timeout))
    return "1 second" if count == 1 else f"{count} seconds"


# ---- what the person reads ----------------------------------------------------

def check_showable(arguments: Mapping[str, Any]) -> None:
    """Raise NotShowable when the arguments cannot all be shown to a person."""
    if len(arguments) > MAX_SHOWN_ARGUMENTS:
        raise NotShowable(
            f"the call has {len(arguments)} arguments, more than the {MAX_SHOWN_ARGUMENTS} a person can be shown"
        )
    for value in arguments.values():
        _spelled(value)


def _spelled(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise NotShowable("an argument cannot be written out to be shown") from exc


def argument_lines(arguments: Mapping[str, Any]) -> list[str]:
    """One line per argument: its name and its value, each as JSON, made printable and kept to a readable length.

    Written as JSON so that every value is quoted: a value cannot look like
    the end of one argument and the start of another, and a line break in it
    shows as \\n. Every argument gets its line, however long the one before.
    """
    check_showable(arguments)
    lines = []
    for name, value in arguments.items():
        shown_name = printable_ends(json.dumps(str(name), ensure_ascii=False), limit=MAX_SHOWN_NAME_CHARS)
        # Not simply cut: what a cut hides is the end, and that is where a padded command or address
        # carries what matters. The start and the end of a long value are shown, as JSON wrote them.
        lines.append(f"  {shown_name}: {printable_ends(_spelled(value), limit=MAX_SHOWN_VALUE_CHARS)}")
    return lines or ["  (none)"]


def _what_is_called(request: ApprovalRequest) -> str:
    tool = request.tool
    if request.method == "resources/subscribe":
        return "subscribe to a resource (its updates keep coming until the session ends)"
    if tool == "resources/read":
        return "read a resource"
    if tool == "prompts/get":
        return "fetch a prompt"
    return f"call the tool {printable_ends(json.dumps(tool, ensure_ascii=False), limit=MAX_SHOWN_NAME_CHARS)}"


def approval_text(request: ApprovalRequest, timeout: float, how_to_answer: str = "", for_client: bool = False) -> str:
    """The question, as the person reads it.

    for_client: the text goes into an elicitation. Then the policy's reason
                is left out (a client might let the model read it), the
                session's marks are listed by label only (not the tools and
                servers that set them), and the characters that Markdown or
                HTML would act on are escaped in the whole text, so that what
                the server named the tool or the agent wrote cannot hide part
                of the question in a client that renders the message (an HTML
                comment, a link that shows other text than its address, an
                entity for an invisible character).
    """
    where = f" on the server '{request.server}'" if request.server else ""
    arguments = "\n".join(argument_lines(request.arguments))
    lines = [
        f"The agent wants to {_what_is_called(request)}{where}.",
        "",
        "Arguments, as the agent wrote them (of a long value, only the start and the end are shown):",
        arguments,
        "",
    ]
    if request.destinations:
        lines.append(f"Where it sends data: {_context_list(request.destinations)}")
    if request.marks:
        marks = _mark_labels(request.marks) if for_client else request.marks
        lines.append(f"What the agent has read in this session: {_context_list(marks)}")
    if not for_client:
        lines.append(f"Why you are asked: {printable(request.reason, limit=300)}")
    if request.digest:
        lines.append(f"Digest of this call: {_shown_digest(request.digest)}")
    lines.append(
        f"If nobody answers within {_seconds(timeout)}, the call is refused. Reference: {request.ref}"
    )
    if how_to_answer:
        lines.append(how_to_answer)
    text = "\n".join(lines)
    return _without_markup(text) if for_client else text


_MARK_CAUSE = " (from "  # where Firewall.approval_context starts a mark's cause


def _mark_labels(marks: tuple[str, ...]) -> tuple[str, ...]:
    """The labels of the marks, each once: "untrusted (from 'fetch')" is "untrusted". For an elicitation."""
    return tuple(dict.fromkeys(mark.split(_MARK_CAUSE, 1)[0] for mark in marks))


def _context_list(entries: tuple[str, ...]) -> str:
    """The marks or destinations of a question on one line: printable, each kept short, at most MAX_SHOWN_CONTEXT."""
    shown = [printable_ends(entry, limit=MAX_SHOWN_CONTEXT_CHARS) for entry in entries[:MAX_SHOWN_CONTEXT]]
    more = len(entries) - len(shown)
    return "; ".join(shown) + (f"; ... (+{more} more)" if more > 0 else "")


def _shown_digest(digest: str) -> str:
    """The digest of the call as it is shown: the firewall's is 16 hex characters; a caller's own is kept short."""
    return printable(digest, limit=MAX_SHOWN_DIGEST_CHARS)


_MARKUP = {"&": "\\u0026", "<": "\\u003c", ">": "\\u003e", "[": "\\u005b", "]": "\\u005d", "`": "\\u0060"}


def _without_markup(text: str) -> str:
    return "".join(_MARKUP.get(ch, ch) for ch in text)


def _title(request: ApprovalRequest) -> str:
    return f"agent-sentinel[{request.server}]: approve a call?" if request.server else "agent-sentinel: approve a call?"


# ---- running a program ------------------------------------------------------------

def run_program(
    argv: list, data: bytes, timeout: float, cwd: str | None = None,
) -> tuple[int | None, bytes, bytes]:
    """Run a program without a shell, give it `data` on standard input, and wait at most `timeout` seconds.

    Returns (exit code, standard output, standard error); the exit code is
    None when the program did not finish in time. It is then stopped together
    with whatever it started (a .cmd file's interpreter, a dialog it opened),
    so a window it left open cannot be answered after the call was refused.
    cwd: the folder it is started in; None for the proxy's own.
    """
    options: dict[str, Any] = {}
    if sys.platform == "win32":
        options["creationflags"] = subprocess.CREATE_NO_WINDOW  # no console window flashing up
    else:
        options["start_new_session"] = True  # its own process group, so all of it can be stopped
    process = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, cwd=cwd, **options
    )
    try:
        out, err = process.communicate(data, timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop_tree(process)
        return None, b"", b""
    return process.returncode, out, err


def _stop_tree(process: subprocess.Popen) -> None:
    """Stop a program and everything it started, then collect it."""
    try:
        if sys.platform == "win32":
            taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
            subprocess.run([taskkill, "/PID", str(process.pid), "/T", "/F"], capture_output=True, check=False)
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        pass
    process.kill()
    try:
        process.communicate(timeout=_GRACE_SECONDS)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        pass  # a grandchild may still hold a pipe; the process itself is gone


def _first_line(data: bytes) -> str:
    lines = data.decode("utf-8", errors="replace").strip().splitlines()
    return printable(lines[0], limit=120) if lines else ""


# ---- the program that shows the dialog -------------------------------------------------

def _effective_user() -> int | None:
    """The number of the user the proxy runs as, or None on a system without user numbers (Windows)."""
    try:
        return os.geteuid()
    except AttributeError:
        return None


def find_dialog_program(
    name: str, environ: Mapping[str, str] = os.environ,
    lstat: Callable[[str], Any] = os.lstat, readlink: Callable[[str], str] = os.readlink,
    euid: Callable[[], int | None] = _effective_user,
) -> tuple[str | None, str]:
    """Find the program that shows the dialog (zenity) where nobody but root could have put it.

    Returns (its full path, "") or (None, why there is no such program).

    The program's exit code is the answer, so one that the agent's tools
    could write would approve every call, and those tools write wherever the
    user can: ~/.local/bin, a virtual environment's bin, a project's
    node_modules/.bin are all on a usual PATH. So the folders of PATH are
    tried in order, the full ones only (a relative folder and an empty one
    mean the folder the proxy runs in), at most MAX_PATH_FOLDERS of them, and
    a program found in one is taken only when `plantable` finds nothing wrong
    on the whole way to it. One that fails is passed over, not run, and the
    reason names it (at most MAX_SKIPPED_NAMED of them). The first that
    passes is returned as it was found, to be run by that full path from
    then on (DialogApprover asks once). But a proxy that runs as root takes
    none: the agent's tools run as it does, and root can write every folder,
    so no place is one they could not have put a program in.

    lstat, readlink: how the file system is read; euid: who the proxy runs as
    (tests give stand-ins). POSIX paths only: the dialog is a program only on
    Linux and its like.
    """
    as_root = euid() == _ROOT_USER
    skipped: dict[str, str] = {}
    for folder in environ.get("PATH", "").split(":")[:MAX_PATH_FOLDERS]:
        if not folder.startswith("/"):
            continue
        candidate = posixpath.join(folder, name)
        if candidate in skipped:
            continue
        try:
            lstat(candidate)
        except OSError:
            continue  # this folder has no program of that name
        problem = plantable(candidate, lstat, readlink)
        if problem is None and as_root:
            return None, (f"the proxy runs as root, so the dialog is not shown: the agent's tools can then write to "
                          f"every folder, that of {_shown_path(candidate)} too, and a program they wrote would "
                          "approve every call")
        if problem is None:
            return candidate, ""
        skipped[candidate] = problem
    if not skipped:
        return None, f"{name} was not found in the folders of PATH (it shows the dialog on Linux)"
    named = [f"{_shown_path(candidate)} ({problem})"
             for candidate, problem in list(skipped.items())[:MAX_SKIPPED_NAMED]]
    more = len(skipped) - len(named)
    return None, (
        f"no {name} that only root could have put in place was found, so the dialog is not shown: a program that "
        "the agent's tools can write would approve every call. Skipped: " + "; ".join(named)
        + (f"; and {more} more" if more > 0 else "")
    )


def plantable(
    path: str, lstat: Callable[[str], Any] = os.lstat, readlink: Callable[[str], str] = os.readlink,
) -> str | None:
    """Why someone other than root could have put the program at `path` there, or could replace it; None when
    only root could.

    The rule, for everything on the way from the root folder to the program:
    every folder, every symbolic link and the program file itself is owned
    by root (user 0), and no folder and not the file can be written by its
    group or by others. A link is followed to where it leads, one step at a
    time as the system follows it, and that way is held to the same rule; at
    most MAX_LINKS_FOLLOWED links and MAX_PARTS_LOOKED_AT parts in all. At
    the end there must be a regular file that may be run.

    So a home folder never qualifies (the user owns it), nor does /tmp
    (anyone may write there, and may hard-link a file of root's into it), nor
    a link of root's that leads into either. Only the mode bits are read: an
    access list that lets someone else write shows in the group's bits, which
    refuses the folder. When the proxy itself runs as root, this proves
    nothing, since every file is then one its own processes could have
    written: find_dialog_program then takes no program at all.
    """
    if not path.startswith("/"):
        return "it is not written as a full path"
    here = "/"  # the folder reached so far: it holds no link, and every part of it passed
    waiting = _names_backwards(path)  # the names still to go through, the next one last
    try:
        problem = _others_can_change(here, lstat(here))
    except OSError:
        return "/ cannot be looked at"
    if problem is not None:
        return problem
    looked_at = links = 0
    while waiting:
        name = waiting.pop()
        if name == "..":
            here = posixpath.dirname(here)  # the folder above a folder that holds no link: already checked
            continue
        looked_at += 1
        if looked_at > MAX_PARTS_LOOKED_AT:
            return f"the way to it has more than {MAX_PARTS_LOOKED_AT} parts"
        entry = posixpath.join(here, name)
        try:
            found = lstat(entry)
        except OSError:
            return f"{_shown_path(entry)} cannot be looked at"
        problem = _others_can_change(entry, found)
        if problem is not None:
            return problem
        if stat.S_ISLNK(found.st_mode):
            links += 1
            if links > MAX_LINKS_FOLLOWED:
                return f"the way to it goes through more than {MAX_LINKS_FOLLOWED} links"
            try:
                target = readlink(entry)
            except OSError:
                return f"the link {_shown_path(entry)} cannot be read"
            if target.startswith("/"):
                here = "/"
            waiting.extend(_names_backwards(target))
        elif stat.S_ISDIR(found.st_mode):
            here = entry
        elif waiting:
            return f"{_shown_path(entry)} is not a folder"
        elif not stat.S_ISREG(found.st_mode):
            return f"{_shown_path(entry)} is not a program file"
        elif not found.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
            return f"{_shown_path(entry)} may not be run"
        else:
            return None
    return f"{_shown_path(here)} is a folder, not a program"


def _others_can_change(entry: str, found: Any) -> str | None:
    """Why someone other than root can replace or rewrite this folder, link or file, or None."""
    if found.st_uid != _ROOT_USER:
        return f"{_shown_path(entry)} is owned by user {found.st_uid}, not by root"
    # A link has no mode of its own to speak of: who may replace it is decided by the folder it is in.
    if not stat.S_ISLNK(found.st_mode) and found.st_mode & _GROUP_OR_OTHERS_MAY_WRITE:
        return f"{_shown_path(entry)} can be written by its group or by others"
    return None


def _names_backwards(path: str) -> list[str]:
    """The names a path goes through, last one first (to pop them in order); "" and "." name nothing."""
    return [name for name in reversed(path.split("/")) if name not in ("", ".")]


def _shown_path(path: str) -> str:
    """A path for a reason the operator reads: a folder's name is whatever someone gave it."""
    return printable(path, limit=200)


# ---- the backends -----------------------------------------------------------------

class DialogApprover:
    """Asks in a window on this machine's desktop (see the module docstring for each system)."""

    name = DIALOG

    def __init__(
        self,
        platform: str = sys.platform,
        environ: Mapping[str, str] = os.environ,
        find: Callable[[str], tuple[str | None, str]] | None = None,
        run: Runner | None = None,
        message_box: Callable[[str, str, int], int] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """The defaults are the real system; tests pass fakes, so that no test ever opens a window.

        find:        the name of the dialog program -> (its full path, "") or (None, why
                     there is none): find_dialog_program, asked once (see _zenity).
        message_box: (text, title, timeout in milliseconds) -> the Windows answer code.
        clock:       seconds, for how long the dialog was open (MIN_SECONDS_TO_APPROVE).
        """
        self._platform = platform
        self._environ = environ
        self._find = find if find is not None else (lambda name: find_dialog_program(name, environ))
        self._run = run if run is not None else run_program
        self._message_box = message_box
        self._clock = clock
        # What the one search for zenity found (see _zenity); None until it is first needed.
        self._found: tuple[str | None, str] | None = None
        self._finding = threading.Lock()

    def describe(self) -> str:
        return DIALOG

    def unavailable(self) -> str | None:
        """Why no dialog can be shown on this machine, or None when one can."""
        if self._platform == "win32":
            if self._message_box is not None or _user32_loads():
                return None
            return "the Windows dialog library (user32) cannot be loaded from the Windows system folder"
        if self._platform == "darwin":
            return None if os.path.isfile(_OSASCRIPT) else f"{_OSASCRIPT} was not found"
        if not (self._environ.get("DISPLAY") or self._environ.get("WAYLAND_DISPLAY")):
            return "no display is set (DISPLAY or WAYLAND_DISPLAY), so no window can be shown"
        zenity, why_not = self._zenity()
        return None if zenity is not None else why_not

    def _zenity(self) -> tuple[str | None, str]:
        """zenity's full path, or None and why there is none to run. Looked for once, and kept.

        The proxy asks at startup whether the dialog can be shown, so the
        search is made then. Keeping its answer means that a program put on
        PATH later, while the proxy runs, is never looked at, and that every
        question is shown by the very file that passed the check. It also
        means that a zenity installed later is found only by the next start.
        """
        with self._finding:
            if self._found is None:
                self._found = self._find(ZENITY)
            return self._found

    def ask(self, request: ApprovalRequest, timeout: float) -> Answer:
        """Show the dialog and wait. An approval given sooner than MIN_SECONDS_TO_APPROVE is refused."""
        opened = self._clock()
        if self._platform == "win32":
            answer = self._ask_windows(request, timeout)
        elif self._platform == "darwin":
            answer = self._ask_macos(request, timeout)
        else:
            answer = self._ask_zenity(request, timeout)
        if answer.approved and self._clock() - opened < MIN_SECONDS_TO_APPROVE:
            return Answer(False, f"'{answer.detail}' came less than {MIN_SECONDS_TO_APPROVE} seconds after the "
                                 "dialog opened, too soon to have been read (keys typed for another window?)")
        return answer

    def _ask_windows(self, request: ApprovalRequest, timeout: float) -> Answer:
        text = approval_text(request, timeout, "Press OK to allow this call, or Cancel to refuse it.")
        message_box = self._message_box or _windows_message_box
        code = message_box(text, _title(request), max(1, int(timeout * 1000)))
        if code == _IDOK:
            return Answer(True, "OK")
        if code == _IDCANCEL:
            return Answer(False, "Cancel")
        if code == _MB_TIMEDOUT:
            return Answer(False, f"no answer within {_seconds(timeout)}", timed_out=True)
        return Answer(False, f"the dialog could not be shown (answer code {code})", asked=False)

    def _ask_macos(self, request: ApprovalRequest, timeout: float) -> Answer:
        text = approval_text(request, timeout, "Choose Allow to allow this call, or Refuse to refuse it.")
        argv = [_OSASCRIPT]
        for line in _OSASCRIPT_LINES:
            argv += ["-e", line]
        argv += [text, _title(request), str(_whole_seconds(timeout))]
        code, out, err = self._run(argv, b"", timeout + _GRACE_SECONDS)
        if code == 0 and out.strip() == _OSASCRIPT_ALLOWED:
            return Answer(True, "Allow")
        # Exit 0 without Allow: the dialog gave up. "Refuse" is the cancel button, which ends osascript
        # with error -128 ("User canceled"). Any other error means the dialog was not shown.
        asked = code is None or code == 0 or b"(-128)" in err
        return Answer(False, _program_detail("osascript", code, out, err, timeout), asked=asked,
                      timed_out=code is None or code == 0)

    def _ask_zenity(self, request: ApprovalRequest, timeout: float) -> Answer:
        zenity, why_not = self._zenity()
        if zenity is None:
            return Answer(False, why_not, asked=False)
        text = approval_text(request, timeout, "Choose Allow to allow this call, or Refuse to refuse it.")
        argv = [
            zenity, "--question", "--title", _title(request),
            # zenity reads backslash escapes in its text: "\n" written by the agent (shown
            # as a backslash and an n) would become a real line break. Doubling every
            # backslash keeps them as written. --no-markup keeps "<b>" and the like as text.
            "--text", text.replace("\\", "\\\\"), "--no-markup",
            "--ok-label", "Allow", "--cancel-label", "Refuse", "--default-cancel",
            "--width", "640", "--timeout", str(_whole_seconds(timeout)),
        ]
        code, out, err = self._run(argv, b"", timeout + _GRACE_SECONDS)
        if code == 0:
            return Answer(True, "Allow")
        # zenity exits with 1 for Refuse or a closed window and 5 when its timeout passed; other codes are errors.
        return Answer(False, _program_detail("zenity", code, out, err, timeout), asked=code in (None, 1, 5),
                      timed_out=code in (None, 5))


def _program_detail(program: str, code: int | None, out: bytes, err: bytes, timeout: float) -> str:
    if code is None:
        return f"no answer within {_seconds(timeout)}"
    problem = _first_line(err) or _first_line(out)
    return f"{program} exited with code {code}" + (f": {problem}" if problem else "")


def _user32() -> Any:
    """user32, taken from the Windows system folder and from nowhere else.

    A library named without a folder is otherwise also looked for in the
    folder of the Python that runs the proxy, which can be a virtual
    environment inside a project. Windows takes user32 from its own folder
    whatever the search order (it is one of its known DLLs); the flag says
    so here rather than leaving it to that list.
    """
    import ctypes

    return ctypes.WinDLL("user32", winmode=_LOAD_FROM_SYSTEM32_ONLY)


def _user32_loads() -> bool:
    try:
        _user32()
    except (ImportError, OSError, AttributeError):
        return False
    return True


def _windows_message_box(text: str, title: str, timeout_ms: int) -> int:
    """Show a Windows message box (always on top, Cancel the default, not forced to the foreground); return the answer.

    MessageBoxTimeoutW closes the box by itself when time is up. It is not in
    Microsoft's documentation but has been in user32 since Windows XP; if it
    is ever missing, MessageBoxW is used, and the proxy's own timeout still
    refuses the call (the box then stays until it is closed, and its answer
    is ignored).
    """
    import ctypes

    user32 = _user32()
    flags = _MB_OKCANCEL | _MB_ICONWARNING | _MB_DEFBUTTON2 | _MB_TOPMOST
    box = getattr(user32, "MessageBoxTimeoutW", None)
    if box is not None:
        box.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_ushort,
                        ctypes.c_uint32)
        box.restype = ctypes.c_int
        return box(None, text, title, flags, 0, timeout_ms)
    box = user32.MessageBoxW
    box.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint)
    box.restype = ctypes.c_int
    return box(None, text, title, flags)


class CommandApprover:
    """Asks the operator's own program (see the module docstring for what it reads and must print).

    program: its full path, as parse_backend found it when the proxy started. It is run by that path
             for every question, in its own folder.
    """

    name = COMMAND

    def __init__(self, program: str, run: Runner | None = None) -> None:
        self.program = program
        self._run = run if run is not None else run_program

    def describe(self) -> str:
        return f"command {self.program}"

    def unavailable(self) -> str | None:
        return None if os.path.isfile(self.program) else f"the program {self.program} no longer exists"

    def ask(self, request: ApprovalRequest, timeout: float) -> Answer:
        data = json.dumps(request.as_json(timeout), ensure_ascii=True).encode("ascii") + b"\n"
        # In its own folder, not the proxy's: that is often the project, where the agent's tools write. A
        # wrapper that starts a helper by a bare name (cmd.exe looks in the current folder first) or by a
        # relative path would otherwise run whatever was put there under that name.
        code, out, err = self._run([self.program], data, timeout, cwd=os.path.dirname(self.program) or None)
        if code is None:
            return Answer(False, f"no answer within {_seconds(timeout)}", timed_out=True)
        if code != 0:
            return Answer(False, _program_detail("the program", code, b"", err, timeout))
        if out not in APPROVE_OUTPUTS:
            return Answer(False, "the program did not print 'approve'")
        return Answer(True, "the program printed 'approve'")


class ElicitationApprover:
    """Asks through the MCP client with a form (elicitation/create).

    The proxy sends the question and receives the answer, because both go
    through its connection to the client; this class builds the one and reads
    the other. It can ask only in a legacy session (2025-06-18 or 2025-11-25)
    whose client declared form elicitation; the proxy decides that per call.
    """

    name = ELICITATION

    def describe(self) -> str:
        return "elicitation (when the client declares it)"

    def unavailable(self) -> str | None:
        return None  # decided by the proxy, from what the client declared

    @staticmethod
    def question(request_id: str, request: ApprovalRequest, timeout: float, version: str) -> dict[str, Any]:
        """The elicitation/create request asking the client's user to approve the call."""
        schema = {
            "type": "object",
            "properties": {
                APPROVE_FIELD: {
                    "type": "boolean",
                    "title": "Allow this call",
                    "description": "Leave this off, or decline, to refuse the call.",
                    "default": False,
                },
            },
            "required": [APPROVE_FIELD],
        }
        params: dict[str, Any] = {}
        if version in _MODE_VERSIONS:
            params["mode"] = "form"
        params["message"] = approval_text(request, timeout, for_client=True)
        params["requestedSchema"] = schema
        return {"jsonrpc": "2.0", "id": request_id, "method": "elicitation/create", "params": params}

    @staticmethod
    def answer(reply: Mapping[str, Any]) -> Answer:
        """Read the client's reply. Only action "accept" with the field exactly true approves.

        An error, or an answer that is not one of the three actions, means the
        form did not reach the person as it should: nobody was asked (Answer.asked).
        """
        result = reply.get("result")
        if "error" in reply or not isinstance(result, dict):
            return Answer(False, "the client answered with an error", asked=False)
        action = result.get("action")
        content = result.get("content")
        if action == "accept" and isinstance(content, dict) and content.get(APPROVE_FIELD) is True:
            return Answer(True, "accepted")
        if action in ("decline", "cancel"):
            return Answer(False, f"{action}d")  # "declined", "cancelled"
        if action == "accept":
            return Answer(False, "accepted without approving")
        return Answer(False, "an answer the proxy cannot read", asked=False)


# One of the proxy's ways to ask a person (--approve-with). Not firewall.Approver, which is the
# callable a library user gives a Firewall.
ApprovalBackend = Union[DialogApprover, CommandApprover, ElicitationApprover]


def declares_form_elicitation(capabilities: Any) -> bool:
    """Whether a client's capabilities (from initialize) say it can show an elicitation form.

    `"elicitation": {}` means form mode (2025-06-18, and kept so in 2025-11-25);
    from 2025-11-25 a client may name its modes: {"form": {}, "url": {}}.
    """
    elicitation = capabilities.get("elicitation") if isinstance(capabilities, dict) else None
    if not isinstance(elicitation, dict):
        return False
    return not elicitation or isinstance(elicitation.get("form"), dict)


def parse_backend(text: str, resolve: Callable[[str], str | None]) -> ApprovalBackend:
    """Read one --approve-with value: "dialog", "elicitation" or "command:<program>".

    resolve: finds a program named without a folder on PATH (never in the
             current folder); mcp_proxy passes the function it uses for the
             server command. Raises ValueError with a message for the operator.

    A command must be a full path, or a name found on PATH: a relative path
    would depend on the folder the client starts the proxy in, and could
    point into a folder the agent can write to. A leading "~" is the home
    folder, as a shell would read it (MCP clients start the proxy without one).
    """
    if text == DIALOG:
        return DialogApprover()
    if text == ELICITATION:
        return ElicitationApprover()
    if text.startswith(COMMAND_PREFIX):
        program = os.path.expanduser(text[len(COMMAND_PREFIX):])
        if not program:
            raise ValueError("write the program after 'command:', for example command:/usr/local/bin/approve")
        if os.path.dirname(program) and not os.path.isabs(program):
            raise ValueError(f"'{printable(program, limit=200)}' is a relative path; write the program's full path")
        found = resolve(program)
        if found is None or not os.path.isfile(found):
            raise ValueError(f"cannot find the program '{printable(program, limit=200)}'")
        if sys.platform != "win32" and not os.access(found, os.X_OK):
            raise ValueError(f"the program '{printable(found, limit=200)}' is not executable")
        return CommandApprover(os.path.abspath(found))
    raise ValueError(
        f"unknown approver '{printable(text, limit=60)}'; write dialog, elicitation or command:<program>"
    )
