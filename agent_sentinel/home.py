"""The folder where agent-sentinel keeps one user's files: the policy, the audit log and the tool pins.

    ~/.agent-sentinel                     on macOS and Linux ($HOME/.agent-sentinel)
    %USERPROFILE%\\.agent-sentinel         on Windows (not %APPDATA%: see below)
    $AGENT_SENTINEL_HOME                  when that variable is set (an absolute path)

    <home>/policy.json      written by `init`
    <home>/audit.jsonl      the audit log that `wrap` gives every wrapped server
    <home>/pins/            one tool pins file per wrapped server
    <home>/hook-state/      the Claude Code hook's session state: flow marks and rate-limit counts
    <home>/sessions/        the flow marks of each proxy --session-group, shared by the proxies of one
                            client run (session.GroupSessionStore)
    <home>/backups/         backups of configuration files in a project under version control, with a
                            .gitignore that ignores them all (config_file.py)

Why not %APPDATA% on Windows: Claude Desktop installed from the Microsoft
Store (an MSIX package) sees a private copy of AppData. Files that a proxy
started by it writes there land in the package's own folder, where `report`
run from an ordinary terminal cannot find them. The user profile folder is
not redirected that way.

Nothing here is found implicitly, with one exception. `wrap` writes the full
path of every file into each wrapped entry, and every command that writes
here prints the full path it used. The exception is a proxy started with
--session-group NAME: it keeps the group's marks in <home>/sessions/NAME.json,
so that every proxy of the group finds the same file (it prints the path).

Permissions. The folders agent-sentinel creates here (the home folder, pins,
hook-state, sessions, backups) are its owner's only: mode 0700 on POSIX
(make_private_folder), and `init` writes the policy with 0600. On Windows,
Python 3.13 and later give a folder made that way an owner-only access list;
earlier versions leave it to the user profile's inherited permissions, which
is why `doctor` warns about a home folder outside the profile.
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import sys
from collections.abc import Mapping
from pathlib import Path

from .cli_common import CommandError
# Owner-only folders (see "Permissions" above). They live in filelock, which the session and hook-state stores
# import too (this module cannot be: it imports what imports them).
from .filelock import make_private_folder  # noqa: F401

ENV_VAR = "AGENT_SENTINEL_HOME"
FOLDER_NAME = ".agent-sentinel"
POLICY_FILE = "policy.json"
AUDIT_FILE = "audit.jsonl"
PINS_FOLDER = "pins"
HOOK_STATE_FOLDER = "hook-state"
# While this file is in the home folder, the hooks and the proxy refuse every call (agent-sentinel stop / resume).
STOP_FILE = "STOP"
SESSIONS_FOLDER = "sessions"
BACKUPS_FOLDER = "backups"
# Claude Code's own folder for one user's settings, and the variable that moves it (claude_config_folder).
CLAUDE_FOLDER_NAME = ".claude"
CLAUDE_CONFIG_ENV_VAR = "CLAUDE_CONFIG_DIR"
MAX_CLAUDE_CONFIG_DIR_CHARS = 4096
# Owner-only: the policy `init` writes (see "Permissions" above).
PRIVATE_FILE_MODE = 0o600


class HomeError(CommandError):
    """The home folder cannot be worked out. Commands print the message and exit with code 2."""


def is_absolute(path: str, platform: str | None = None) -> bool:
    """True for a full path. On Windows that needs a drive or a network share: "\\\\folder" depends on the drive.

    "~" is not expanded here, since AGENT_SENTINEL_HOME never is. Paths the
    proxy reads with "~" as the home folder (--policy and the other file
    options) are expanded by the caller first, as doctor does.
    """
    platform = platform or sys.platform
    if platform == "win32":
        drive, rest = ntpath.splitdrive(path)
        return bool(drive) and rest.startswith(("\\", "/"))
    return path.startswith("/")


def user_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    """The user's own folder: %USERPROFILE% on Windows, $HOME elsewhere. None if the environment does not say.

    Read from the environment given (os.environ by default), so that tests
    and commands can point everything at a temporary folder.
    """
    environ = os.environ if environ is None else environ
    platform = platform or sys.platform
    if platform == "win32":
        candidates = [environ.get("USERPROFILE", "")]
        if environ.get("HOMEDRIVE") and environ.get("HOMEPATH"):
            candidates.append(environ["HOMEDRIVE"] + environ["HOMEPATH"])
    else:
        candidates = [environ.get("HOME", "")]
    for candidate in candidates:
        if candidate and is_absolute(candidate, platform):
            return Path(candidate)
    return None


def claude_config_dir(environ: Mapping[str, str] | None = None, platform: str | None = None) -> str | None:
    """What CLAUDE_CONFIG_DIR says, when it names a folder by a full path; None when it is not set, or is
    not a full path, is longer than MAX_CLAUDE_CONFIG_DIR_CHARS or holds a NUL (it is then not used)."""
    environ = os.environ if environ is None else environ
    moved = environ.get(CLAUDE_CONFIG_ENV_VAR, "")
    if (not isinstance(moved, str) or not moved or len(moved) > MAX_CLAUDE_CONFIG_DIR_CHARS or "\x00" in moved
            or not is_absolute(moved, platform)):
        return None
    return moved


def claude_config_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path | None:
    """The folder Claude Code keeps one user's settings in (settings.json, dev-mods): the folder
    CLAUDE_CONFIG_DIR names when that is set to a full path, as Claude Code reads it, and .claude in the
    user's own folder otherwise. None if the environment says neither.

    The one definition of where the user's settings are: the hook's settings snapshot and `doctor` both
    ask here, so that they cannot come to read different files.
    """
    moved = claude_config_dir(environ, platform)
    if moved is not None:
        return Path(moved)
    user = user_folder(environ, platform)
    return None if user is None else user / CLAUDE_FOLDER_NAME


def home_folder(environ: Mapping[str, str] | None = None, platform: str | None = None) -> Path:
    """The agent-sentinel home folder (see the module docstring). Raises HomeError if it cannot be worked out.

    AGENT_SENTINEL_HOME must be an absolute path: a relative one would mean a
    different folder for every program that starts in a different place,
    which is the very problem this folder exists to avoid. "~" is not
    expanded, because a client application that sets the variable would not
    expand it either.
    """
    environ = os.environ if environ is None else environ
    platform = platform or sys.platform
    chosen = environ.get(ENV_VAR, "")
    if chosen:
        if not is_absolute(chosen, platform):
            raise HomeError(
                f"{ENV_VAR} must be a full path, such as {_example_path(platform)}; got {chosen!r}"
            )
        # By the path rules of the platform asked about, not of the one this runs on: ntpath reads
        # "C:\\Users\\me\\..\\x" as a path with folders in it wherever the question is asked.
        rules = ntpath if platform == "win32" else posixpath
        return Path(rules.normpath(chosen))
    folder = user_folder(environ, platform)
    if folder is None:
        variable = "USERPROFILE" if platform == "win32" else "HOME"
        raise HomeError(f"cannot tell where your home folder is: {variable} is not set. Set {ENV_VAR} to a full path")
    return folder / FOLDER_NAME


def _example_path(platform: str) -> str:
    return r"C:\Users\me\.agent-sentinel" if platform == "win32" else "/home/me/.agent-sentinel"


def policy_file(home: Path) -> Path:
    return home / POLICY_FILE


def audit_file(home: Path) -> Path:
    return home / AUDIT_FILE


def pins_folder(home: Path) -> Path:
    return home / PINS_FOLDER


def stop_file(home: Path) -> Path:
    return home / STOP_FILE


def current_stop_file() -> Path | None:
    """The stop file of the home folder this process uses, or None when no home folder can be worked out:
    agent-sentinel stop, which writes it, could not have worked one out either."""
    try:
        return stop_file(home_folder())
    except HomeError:
        return None


def hook_state_folder(home: Path) -> Path:
    return home / HOOK_STATE_FOLDER


def sessions_folder(home: Path) -> Path:
    return home / SESSIONS_FOLDER


def make_folders(home: Path) -> list[Path]:
    """Create the home folder and its pins folder (owner-only) if they are missing; return those created."""
    created = []
    for folder in (home, pins_folder(home)):
        if not folder.is_dir():
            try:
                make_private_folder(folder)
            except OSError as exc:
                raise HomeError(f"cannot create the folder {folder}: {exc.strerror or exc}") from exc
            created.append(folder)
    return created
