"""Allow-once codes: one call that a hook refused because nobody could be asked, allowed once by a person.

A hook answers a policy's "ask" with the host's own permission prompt where
the host shows one. Where it shows none (Claude Code in bypassPermissions
mode, auto mode under hook.treat_auto_as_non_prompting, a host or an event
that cannot ask), the call is refused, since a call that needs a person must
not go ahead unseen. The refusal then carries a short code:

    Blocked by agent-sentinel: ...; a person can allow this one call once by running
    agent-sentinel allow-once K7QM-2XPD in a terminal (ref 1a2b3c4d)

and the hook keeps an OFFER for it in <state folder>/allow-once/: the
code, the host, the session, the SHA-256 of the policy file, the call (its
tool and the JSON copy of its arguments that the policy judged) and the
whole SHA-256 of that call (session_limits.call_sha256), for OFFER_SECONDS.

`agent-sentinel allow-once CODE` (cli_allow_once.py) runs only in a terminal
a person types in, shows the whole call the way an approval question shows
it, and asks for the word "allow". It then writes a GRANT, bound to the host,
the session, the policy's SHA-256 and the call's whole SHA-256, valid for a
TTL (DEFAULT_TTL_SECONDS, at most MAX_TTL_SECONDS), and removes the offer:
a code is confirmed once.

The next call the hook refuses for the same reason looks for a grant of
exactly that call (consume). One that is there, unexpired and of the same
host, session, policy and call is removed under the folder's lock and only
then honoured, so that of two hook processes racing for it exactly one gets
it; the call is then approved through Firewall.finish_approval, whose
audit record names the code ("allow-once code ..."), and the flow rules are
checked again as for any approval. A grant for other arguments, another
session or another policy, an expired one, or one that cannot be read does
nothing. A grant is never a rule: it allows one call, once, and nothing is
learnt from it.

What keeps the agent from approving its own call: the folder is inside
agent-sentinel's own state folder, which the templates keep every tool of
the agent from writing; the command reader classes `agent-sentinel
allow-once` as config_write, so the templates refuse it as a shell command;
and the command refuses to run without a terminal on its standard input and
output. A program that makes a terminal of its own (a pseudo-terminal) gets
past that last check: the first two, and the person reading the screen, are
what stand. The offer holds the call's arguments in clear text, as the
audit log does; the folder is its owner's only (filelock.make_private_folder).
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from . import jsonutil
from .digests import sha256
from .filelock import NotARegularFile, locked, make_private_folder, read_regular_file, replace_file

FOLDER_NAME = "allow-once"  # inside the hook's state folder
LOCK_FILE_NAME = "allow-once.lock"
# A code: CODE_CHARS characters of CODE_ALPHABET (32 of them, without I, O, 0 and 1, which are easy to mistake),
# shown in two halves with a "-" between them. 40 random bits.
CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
CODE_CHARS = 8
# How long a code can be confirmed after the refusal that offered it, in seconds.
OFFER_SECONDS = 3_600
# How long a grant stays usable: the default, and the most --ttl may give (seconds).
DEFAULT_TTL_SECONDS = 600
MAX_TTL_SECONDS = 3_600
# Bounds on the folder: past MAX_OFFERS offers no code is offered (the call is refused as before); past
# MAX_GRANTS grants no grant is written. Expired files are removed whenever an offer or a grant is written.
MAX_OFFERS = 200
MAX_GRANTS = 200
MAX_FOLDER_ENTRIES = 2_000  # entries of the folder looked at when it is cleared of expired files
# The largest offer (its arguments are the call's), and the largest grant, in bytes.
MAX_OFFER_BYTES = 256 * 1024
MAX_GRANT_BYTES = 4 * 1024
MAX_TEXT_CHARS = 1_000  # the reason an offer keeps
LOCK_SECONDS = 5.0

OFFER_FORMAT = "agent-sentinel-allow-once-offer"
GRANT_FORMAT = "agent-sentinel-allow-once-grant"
FILE_VERSION = 1
_OFFER_KEYS = frozenset({"format", "version", "code", "host", "session", "policy_sha256", "call_sha256", "tool",
                         "arguments", "reason", "ref", "created", "expires"})
_GRANT_KEYS = frozenset({"format", "version", "code", "host", "session", "policy_sha256", "call_sha256", "created",
                         "expires"})
# What the audit record of an approval names as the approver (Firewall.finish_approval).
APPROVER = "allow-once"


class AllowOnceError(Exception):
    """An offer or a grant cannot be read or written. Its text says why, for the person at the terminal."""


@dataclass(frozen=True)
class Offer:
    """A refused call a person may allow once: what its file holds."""

    code: str
    host: str
    session: str
    policy_sha256: str
    call_sha256: str
    tool: str
    arguments: dict[str, Any]
    reason: str
    ref: str
    created: float
    expires: float


def folder(state_dir: str | Path) -> Path:
    """The folder of the offers and grants of a hook whose state folder is `state_dir`."""
    return Path(state_dir) / FOLDER_NAME


def normal_code(text: Any) -> str | None:
    """The code a person typed, as the files name it (upper case, without the "-"); None when it is no code."""
    if not isinstance(text, str) or len(text) > 2 * CODE_CHARS:
        return None
    code = text.strip().replace("-", "").upper()
    if len(code) != CODE_CHARS or any(char not in CODE_ALPHABET for char in code):
        return None
    return code


def shown_code(code: str) -> str:
    """A code as it is shown: "K7QM-2XPD"."""
    half = CODE_CHARS // 2
    return f"{code[:half]}-{code[half:]}"


def new_code() -> str:
    """A random code. 256 is a multiple of 32, so every character is equally likely."""
    return "".join(CODE_ALPHABET[byte % len(CODE_ALPHABET)] for byte in os.urandom(CODE_CHARS))


def _binding(host: str, session: str, policy_sha256: str, call_sha256: str) -> str:
    """The name a grant is kept under: a hash of everything it is bound to."""
    written = json.dumps([host, session, policy_sha256, call_sha256], ensure_ascii=True)
    return sha256(written.encode("ascii")).hexdigest()[:32]


def _offer_path(where: Path, code: str) -> Path:
    return where / f"offer-{code}.json"


def _grant_path(where: Path, host: str, session: str, policy_sha256: str, call_sha256: str) -> Path:
    return where / f"grant-{_binding(host, session, policy_sha256, call_sha256)}.json"


# ---- the hook's side ---------------------------------------------------------------------------------

def offer(state_dir: str | Path, *, host: str, session: str, policy_sha256: str, call_sha256: str, tool: str,
          arguments: dict[str, Any], reason: str, ref: str, now: float | None = None) -> str | None:
    """Keep an offer for a refused call and return its code; None when none could be kept (the call is
    refused as it is, without a code): the folder cannot be written, it holds MAX_OFFERS offers, or the
    call is larger than MAX_OFFER_BYTES. Never raises."""
    now = time.time() if now is None else now
    try:
        where = folder(state_dir)
        make_private_folder(where)
        with locked(where / LOCK_FILE_NAME, LOCK_SECONDS):
            offers, _ = _cleared(where, now)
            if offers >= MAX_OFFERS:
                return None
            code = new_code()
            path = _offer_path(where, code)
            if path.exists():
                return None  # 40 random bits met another offer's: no code this time
            document = {
                "format": OFFER_FORMAT, "version": FILE_VERSION, "code": code, "host": host, "session": session,
                "policy_sha256": policy_sha256, "call_sha256": call_sha256, "tool": tool, "arguments": arguments,
                "reason": reason[:MAX_TEXT_CHARS], "ref": ref, "created": now, "expires": now + OFFER_SECONDS,
            }
            data = json.dumps(document, ensure_ascii=True, indent=1).encode("ascii")
            if len(data) > MAX_OFFER_BYTES:
                return None
            replace_file(path, data)
            return code
    except Exception:  # no code: the refusal stands as it is
        return None


def consume(state_dir: str | Path, *, host: str, session: str, policy_sha256: str, call_sha256: str,
            now: float | None = None) -> str | None:
    """Use up the grant of exactly this call, if a person gave one that is still valid: its code, or None.

    Under the folder's lock the grant is read, checked and removed; it is
    honoured only once the removal succeeded, so that two processes racing
    for it never both get it. An expired grant is removed and does nothing,
    and one that cannot be read does nothing. Never raises.
    """
    now = time.time() if now is None else now
    try:
        where = folder(state_dir)
        path = _grant_path(where, host, session, policy_sha256, call_sha256)
        if not path.exists():
            return None  # the usual case, without taking the lock
        with locked(where / LOCK_FILE_NAME, LOCK_SECONDS):
            try:
                document = _read(path, MAX_GRANT_BYTES)
            except FileNotFoundError:
                return None  # another process used it first
            valid = (_grant_problem(document) is None and document["host"] == host
                     and document["session"] == session and document["policy_sha256"] == policy_sha256
                     and document["call_sha256"] == call_sha256
                     # `allow-once` removes the offer under the same lock as it writes the grant, and says
                     # the grant failed when it cannot: a grant whose offer is still there is not honoured.
                     and not _offer_path(where, document["code"]).exists())
            os.remove(path)  # used, expired or broken: it is gone either way, before anything is honoured
            if not valid or not document["created"] <= now < document["expires"]:
                return None
            return document["code"]
    except Exception:  # no grant that could be used: the call is refused
        return None


# ---- the command's side ------------------------------------------------------------------------------

def read_offer(state_dir: str | Path, code: str, now: float | None = None) -> Offer:
    """The offer of a code (normal_code), still valid; AllowOnceError otherwise."""
    now = time.time() if now is None else now
    path = _offer_path(folder(state_dir), code)
    try:
        document = _read(path, MAX_OFFER_BYTES)
    except FileNotFoundError:
        raise AllowOnceError(f"there is no refused call with the code {shown_code(code)} in {folder(state_dir)}: "
                             "it was never offered there, it was confirmed already, or it expired and was removed "
                             "(a code can be confirmed for an hour after the refusal; the agent's next attempt at "
                             "the call gives a new one)") from None
    except (OSError, ValueError) as exc:
        raise AllowOnceError(f"the refused call of the code {shown_code(code)} cannot be read: {exc}") from None
    problem = _offer_problem(document)
    if problem is not None or document["code"] != code:
        raise AllowOnceError(f"the file of the code {shown_code(code)} ({path}) is not valid: "
                             f"{problem or 'it names another code'}")
    if not document["created"] <= now < document["expires"]:
        raise AllowOnceError(f"the code {shown_code(code)} expired: a code can be confirmed for an hour after the "
                             "refusal. The agent's next attempt at the call gives a new one")
    from .session_limits import call_sha256  # the hash the hook bound the offer to

    if call_sha256(document["tool"], document["arguments"]) != document["call_sha256"]:
        # The person would be shown one call and the grant would release another.
        raise AllowOnceError(f"the file of the code {shown_code(code)} ({path}) is not valid: the call it shows is "
                             "not the call it would allow. Nothing was allowed; look at who wrote that file")
    return Offer(**{key: document[key] for key in Offer.__dataclass_fields__})


def grant(state_dir: str | Path, refused: Offer, ttl: int, now: float | None = None) -> tuple[Path, float]:
    """Allow the call of an offer once, for `ttl` seconds: write its grant and remove the offer.

    Returns the grant's path and when it expires. AllowOnceError when the
    offer is gone by now (confirmed by another run), the folder holds
    MAX_GRANTS grants, or the grant cannot be written.
    """
    now = time.time() if now is None else now
    if not 0 < ttl <= MAX_TTL_SECONDS:
        raise AllowOnceError(f"the time a grant lasts must be 1 to {MAX_TTL_SECONDS} seconds")
    where = folder(state_dir)
    try:
        with locked(where / LOCK_FILE_NAME, LOCK_SECONDS):
            offer_path = _offer_path(where, refused.code)
            if not offer_path.exists():
                raise AllowOnceError(f"the code {shown_code(refused.code)} was confirmed or removed meanwhile")
            _, grants = _cleared(where, now)
            if grants >= MAX_GRANTS:
                raise AllowOnceError(f"{where} holds {MAX_GRANTS} grants that are not used yet; no more are written")
            path = _grant_path(where, refused.host, refused.session, refused.policy_sha256, refused.call_sha256)
            expires = now + ttl
            document = {
                "format": GRANT_FORMAT, "version": FILE_VERSION, "code": refused.code, "host": refused.host,
                "session": refused.session, "policy_sha256": refused.policy_sha256,
                "call_sha256": refused.call_sha256, "created": now, "expires": expires,
            }
            replace_file(path, json.dumps(document, ensure_ascii=True, indent=1).encode("ascii"))
            os.remove(offer_path)  # a code is confirmed once
            return path, expires
    except OSError as exc:
        raise AllowOnceError(f"the grant could not be written in {where}: {exc}") from None


# ---- the files ---------------------------------------------------------------------------------------

def _read(path: Path, limit: int) -> Any:
    """A file's JSON, strictly; FileNotFoundError, OSError or ValueError."""
    try:
        data = read_regular_file(path, limit)
    except NotARegularFile as exc:
        raise ValueError("it is not a regular file") from exc
    if len(data) > limit:
        raise ValueError("it is too large")
    return jsonutil.loads(data.decode("utf-8"))


def _hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and all(char in "0123456789abcdef" for char in value)


def _time(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value < 1e12


def _common_problem(document: Any, format_name: str, keys: frozenset[str]) -> str | None:
    """What is wrong with the members an offer and a grant share, or None."""
    if not isinstance(document, dict) or set(document) != keys:
        return "unexpected contents"
    if document["format"] != format_name or document["version"] != FILE_VERSION:
        return "unknown format or version"
    if normal_code(document["code"]) != document["code"]:
        return "the code is malformed"
    if not all(isinstance(document[key], str) and 0 < len(document[key]) <= 256 for key in ("host", "session")):
        return "the host or the session is malformed"
    if not _hex(document["policy_sha256"], 64) or not _hex(document["call_sha256"], 64):
        return "a SHA-256 is malformed"
    if not _time(document["created"]) or not _time(document["expires"]):
        return "a time is malformed"
    return None


def _offer_problem(document: Any) -> str | None:
    problem = _common_problem(document, OFFER_FORMAT, _OFFER_KEYS)
    if problem is not None:
        return problem
    if not isinstance(document["tool"], str) or not isinstance(document["arguments"], dict):
        return "the call is malformed"
    if not isinstance(document["reason"], str) or not isinstance(document["ref"], str):
        return "the reason is malformed"
    if document["expires"] - document["created"] > OFFER_SECONDS:
        return "it lasts longer than an offer may"
    return None


def _grant_problem(document: Any) -> str | None:
    problem = _common_problem(document, GRANT_FORMAT, _GRANT_KEYS)
    if problem is None and not 0 < document["expires"] - document["created"] <= MAX_TTL_SECONDS:
        return "it lasts longer than a grant may"
    return problem


def _entries(where: Path) -> Iterator[os.DirEntry]:
    """The first MAX_FOLDER_ENTRIES entries of the folder."""
    with os.scandir(where) as found:
        for count, entry in enumerate(found):
            if count >= MAX_FOLDER_ENTRIES:
                return
            yield entry


def _cleared(where: Path, now: float) -> tuple[int, int]:
    """Remove the offers and grants that expired (by when their file was written), under the lock; return how
    many offers and grants are left. A file that cannot be removed is counted."""
    offers = grants = 0
    for entry in list(_entries(where)):
        name = entry.name
        if not name.endswith(".json") or not name.startswith(("offer-", "grant-")):
            continue
        is_offer = name.startswith("offer-")
        try:
            if now - entry.stat(follow_symlinks=False).st_mtime > (OFFER_SECONDS if is_offer else MAX_TTL_SECONDS):
                os.remove(entry.path)
                continue
        except OSError:
            pass
        if is_offer:
            offers += 1
        else:
            grants += 1
    return offers, grants
