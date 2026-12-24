"""A tool result the proxy withheld, kept so that a person can read it and release it: for `release`.

When the proxy withholds a result (an injection in it, a secret, a schema it does not match), the agent is
told so and the result is gone. For a tool that only reads, the person can loosen the policy and have the
agent call again. For a tool that did something (sent the mail, made the payment, created the ticket), calling
again does it twice, and what the tool answered the first time is exactly what was lost. Trail of Bits'
mcp-context-protector keeps such a result in a quarantine file and has the model fetch it with a tool of its
own once a person released it (its quarantine.py and README, as a research pass relayed them on 2026-12-23).

Here, with `approvals.keep_withheld_results` true in the policy, the proxy keeps the result of a tools/call
it withholds, as the server sent it, in <agent-sentinel's folder>/withheld/, for KEEP_SECONDS, and the refusal
the agent gets carries a code:

    ...; what the tool returned was kept: a person can read it and release it by running
    agent-sentinel release K7QM-2XPD in a terminal

`agent-sentinel release CODE` (cli_release.py) runs only in a terminal a person types in. It shows the call
and the kept result as text, says why it was withheld, and asks for the word "release". The entry is then
marked released, for RELEASE_SECONDS. When the agent makes exactly that call again (the same server, tool and
arguments: session_limits.call_sha256), the proxy answers it from the kept result and does not send the call
to the server, so the tool does not run a second time. The entry is removed under the folder's lock before
it is used, so it answers one call. Nothing else changes: the policy judges that second call as any other
before the kept result is looked for, and a released result is given once.

What this does not do: it does not check the released result again (the person who read it decided), though
the flow marks of the call are set as for any result; it keeps only a result the check of its content
withheld (an injection, a secret that is not replaced, text that cannot be checked), not one withheld for
its size, its schema or a budget; it keeps nothing for a result of resources/read or prompts/get, for a
result larger than MAX_RESULT_BYTES, or once MAX_KEPT entries are kept; and it is the proxy's alone, so a
result a hook withholds is not kept. The kept file holds the result in clear text, as
the server sent it: secrets in it are in it. The folder is its owner's only (filelock.make_private_folder),
inside agent-sentinel's own folder, which the templates keep every tool of the agent from reading or
writing; the command reader classes `agent-sentinel release` as config_write, so the templates refuse it as
a shell command; and the command refuses to run without a terminal.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from . import jsonutil
from .allow_once import CODE_ALPHABET, CODE_CHARS, new_code, normal_code, shown_code
from .digests import sha256
from .filelock import NotARegularFile, locked, make_private_folder, read_regular_file, replace_file

__all__ = ["FOLDER_NAME", "Kept", "WithheldError", "entries", "keep", "normal_code", "read", "release", "shown_code",
           "take", "CODE_ALPHABET", "CODE_CHARS"]

FOLDER_NAME = "withheld"  # inside agent-sentinel's own folder
LOCK_FILE_NAME = "withheld.lock"
KEEP_SECONDS = 24 * 3_600  # how long a withheld result is kept for a person to read
RELEASE_SECONDS = 3_600  # how long a released result waits for the agent's call
MAX_KEPT = 50  # entries kept at once; past that nothing more is kept
MAX_RESULT_BYTES = 1024 * 1024  # of one kept result, as JSON
MAX_FILE_BYTES = MAX_RESULT_BYTES + 256 * 1024
MAX_FOLDER_ENTRIES = 1_000  # entries of the folder looked at when it is cleared
MAX_TEXT_CHARS = 1_000  # of the reason an entry keeps
MAX_NAME_CHARS = 200
LOCK_SECONDS = 5.0
FORMAT = "agent-sentinel-withheld-result"
FILE_VERSION = 1
_KEYS = frozenset({"format", "version", "code", "server", "tool", "call_sha256", "arguments", "result", "rule",
                   "reason", "ref", "created", "expires", "released"})


class WithheldError(Exception):
    """A kept result cannot be read or released; the message says why, for the person at the terminal."""


@dataclass(frozen=True)
class Kept:
    code: str
    server: str
    tool: str
    call_sha256: str
    arguments: Any  # the call's arguments, as the proxy judged them
    result: Any  # the result, as the server sent it
    rule: str  # the rule that withheld it
    reason: str
    ref: str  # the audit record's ref
    created: float
    expires: float
    released: float | None  # when a person released it; None while nobody has


def folder(home: str | Path) -> Path:
    """The folder of the kept results, in agent-sentinel's own folder `home`."""
    return Path(home) / FOLDER_NAME


def _path(where: Path, code: str) -> Path:
    return where / f"kept-{code}.json"


def _binding(server: str, tool: str, call_sha256: str) -> str:
    """What a kept result answers: a hash of the server, the tool and the call."""
    return sha256(json.dumps([server, tool, call_sha256], ensure_ascii=True).encode("ascii")).hexdigest()


def _read_file(path: Path) -> Any:
    try:
        data = read_regular_file(path, MAX_FILE_BYTES)
    except NotARegularFile as exc:
        raise ValueError("it is not a regular file") from exc
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("it is too large")
    return jsonutil.loads(data.decode("utf-8"))


def _problem(document: Any) -> str | None:
    if not isinstance(document, dict) or set(document) != _KEYS:
        return "it does not have the members of a kept result"
    if document["format"] != FORMAT or document["version"] != FILE_VERSION:
        return "it is not a kept result of this version"
    if normal_code(document["code"]) != document["code"]:
        return "its code is not a code"
    for name in ("server", "tool", "rule", "reason", "ref", "call_sha256"):
        if not isinstance(document[name], str) or len(document[name]) > max(MAX_TEXT_CHARS, MAX_NAME_CHARS):
            return f"its \"{name}\" is not a short text"
    for name in ("created", "expires"):
        if isinstance(document[name], bool) or not isinstance(document[name], (int, float)):
            return f"its \"{name}\" is not a time"
    released = document["released"]
    if released is not None and (isinstance(released, bool) or not isinstance(released, (int, float))):
        return "its \"released\" is not a time"
    return None


def _kept(document: dict[str, Any]) -> Kept:
    return Kept(document["code"], document["server"], document["tool"], document["call_sha256"],
                document["arguments"], document["result"], document["rule"], document["reason"], document["ref"],
                float(document["created"]), float(document["expires"]),
                float(document["released"]) if document["released"] is not None else None)


def _files(where: Path) -> Iterator[os.DirEntry]:
    """The first MAX_FOLDER_ENTRIES kept files of the folder."""
    with os.scandir(where) as found:
        for count, entry in enumerate(found):
            if count >= MAX_FOLDER_ENTRIES:
                return
            if entry.name.startswith("kept-") and entry.name.endswith(".json"):
                yield entry


def _cleared(where: Path, now: float) -> int:
    """Remove the entries that are older than they are kept for (by when their file was written), under the
    lock; how many are left. A file that cannot be removed is counted."""
    left = 0
    for entry in list(_files(where)):
        try:
            if now - entry.stat(follow_symlinks=False).st_mtime > KEEP_SECONDS + RELEASE_SECONDS:
                os.remove(entry.path)
                continue
        except OSError:
            pass
        left += 1
    return left


# ---- the proxy's side --------------------------------------------------------------------------------

def keep(home: str | Path, *, server: str, tool: str, call_sha256: str, arguments: Any, result: Any, rule: str,
         reason: str, ref: str, now: float | None = None) -> str | None:
    """Keep a withheld result and return its code; None when it could not be kept (it is then withheld as
    before, without a code): the folder cannot be written, it holds MAX_KEPT entries, or the result is larger
    than MAX_RESULT_BYTES. Never raises."""
    now = time.time() if now is None else now
    try:
        where = folder(home)
        make_private_folder(where)
        with locked(where / LOCK_FILE_NAME, LOCK_SECONDS):
            if _cleared(where, now) >= MAX_KEPT:
                return None
            code = new_code()
            path = _path(where, code)
            if path.exists():
                return None
            document = {
                "format": FORMAT, "version": FILE_VERSION, "code": code, "server": server[:MAX_NAME_CHARS],
                "tool": tool[:MAX_NAME_CHARS], "call_sha256": call_sha256, "arguments": arguments, "result": result,
                "rule": rule[:MAX_NAME_CHARS], "reason": reason[:MAX_TEXT_CHARS], "ref": ref[:MAX_NAME_CHARS],
                "created": now, "expires": now + KEEP_SECONDS, "released": None,
            }
            data = json.dumps(document, ensure_ascii=True).encode("ascii")
            if len(data) > MAX_RESULT_BYTES:
                return None
            replace_file(path, data)
            return code
    except Exception:  # nothing kept: the result is withheld as it was
        return None


def take(home: str | Path, *, server: str, tool: str, call_sha256: str, now: float | None = None) -> Kept | None:
    """Use up the released result of exactly this call, if a person released one that is still valid.

    Under the folder's lock the entry is read, checked and removed, and it is handed back only once the
    removal succeeded, so that two calls never both get it. Never raises.
    """
    now = time.time() if now is None else now
    try:
        where = folder(home)
        if not where.is_dir():
            return None  # the usual case
        wanted = _binding(server[:MAX_NAME_CHARS], tool[:MAX_NAME_CHARS], call_sha256)
        with locked(where / LOCK_FILE_NAME, LOCK_SECONDS):
            for entry in list(_files(where)):
                try:
                    document = _read_file(Path(entry.path))
                except (OSError, ValueError):
                    continue
                if _problem(document) is not None or document["released"] is None:
                    continue
                if _binding(document["server"], document["tool"], document["call_sha256"]) != wanted:
                    continue
                os.remove(entry.path)  # used or expired: gone either way, before anything is handed back
                if document["released"] <= now < document["released"] + RELEASE_SECONDS:
                    return _kept(document)
                return None
    except Exception:  # nothing that could be used: the call goes to the server as any other
        return None
    return None


# ---- the command's side ------------------------------------------------------------------------------

def read(home: str | Path, code: str, now: float | None = None) -> Kept:
    """The kept result of a code; WithheldError when there is none that can be released."""
    now = time.time() if now is None else now
    path = _path(folder(home), code)
    try:
        document = _read_file(path)
    except FileNotFoundError:
        raise WithheldError(f"no kept result has the code {shown_code(code)}: it was never kept, it was released "
                            f"and used, or it is older than {KEEP_SECONDS // 3600} hours") from None
    except (OSError, ValueError) as exc:
        raise WithheldError(f"the kept result {shown_code(code)} cannot be read: {exc}") from None
    problem = _problem(document)
    if problem is not None or document["code"] != code:
        raise WithheldError(f"the kept result {shown_code(code)} cannot be used: {problem or 'it names another code'}")
    if now >= document["expires"]:
        raise WithheldError(f"the kept result {shown_code(code)} is older than {KEEP_SECONDS // 3600} hours and is no "
                            "longer released")
    return _kept(document)


def release(home: str | Path, kept: Kept, now: float | None = None) -> float:
    """Mark a kept result released; when the release ends. WithheldError when it cannot be written."""
    now = time.time() if now is None else now
    where = folder(home)
    path = _path(where, kept.code)
    try:
        with locked(where / LOCK_FILE_NAME, LOCK_SECONDS):
            document = _read_file(path)
            if _problem(document) is not None or document["code"] != kept.code:
                raise WithheldError(f"the kept result {shown_code(kept.code)} changed while it was shown: nothing "
                                    "was released")
            document["released"] = now
            replace_file(path, json.dumps(document, ensure_ascii=True).encode("ascii"))
    except WithheldError:
        raise
    except Exception as exc:
        raise WithheldError(f"the release could not be written ({type(exc).__name__}): nothing was "
                            "released") from None
    return now + RELEASE_SECONDS


def entries(home: str | Path, now: float | None = None) -> list[Kept]:
    """The kept results that can still be released or used, oldest first; [] when there are none."""
    now = time.time() if now is None else now
    where = folder(home)
    found = []
    try:
        for entry in list(_files(where)):
            try:
                document = _read_file(Path(entry.path))
            except (OSError, ValueError):
                continue
            if _problem(document) is None and now < document["expires"]:
                found.append(_kept(document))
    except OSError:
        return []
    return sorted(found, key=lambda kept: kept.created)
