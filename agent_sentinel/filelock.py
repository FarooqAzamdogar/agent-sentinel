"""Operating-system file locks, for files that several processes write, and replacing a file in one step.

Two things need the locks: the audit log, which several proxies may share,
and the session state of flow rules (session.py), which every hook process
reads and updates. Each lock covers one byte at the start of the file,
whatever the file's length, so a lock file may be empty.

`replace_file` is how every file agent-sentinel rewrites is written (pins,
session state, rate-limit counts, client configurations).

`make_private_folder` is how every folder agent-sentinel creates is made:
readable by its owner only (mode 0700 on POSIX), the missing folders above
it too.

`read_regular_file` is how every file agent-sentinel keeps its state in is
read (pins, session state, rate-limit counts, the hook's records): a named
pipe or a device put where one belongs is refused, and never waited for.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

# How long to wait for a lock on Windows before giving up with OSError.
LOCK_TIMEOUT_SECONDS = 10.0
# A waiter looks again for a lock after a pause that doubles from a millisecond up to this. Whoever takes the
# lock again and again leaves it free for longer than this between two turns, or a waiter may never see it free
# (pins.LOCK_TURN_SECONDS).
MAX_LOCK_PAUSE_SECONDS = 0.05
# os.replace can fail on Windows for a moment while another program (a virus
# scanner, a file indexer, a reader of the file) has the file open.
REPLACE_ATTEMPTS = 5
REPLACE_PAUSE_SECONDS = 0.1
# The temporary file replace_file writes is named "." + the file's name + "." + eight characters that
# tempfile.mkstemp chooses + ".tmp". A process killed in the middle of a write leaves it behind;
# TEMPORARY_NAME_ENDING is a regular expression for what follows the file's name in it, for whoever
# clears such files away (hook_state.prune_state_files).
_TEMPORARY_SUFFIX = ".tmp"
TEMPORARY_NAME_ENDING = r"\.[a-z0-9_]{8}" + re.escape(_TEMPORARY_SUFFIX)
# The folders agent-sentinel creates are its owner's only; and how many missing ones above it are created at most.
PRIVATE_FOLDER_MODE = 0o700
MAX_FOLDERS_CREATED = 64


def make_private_folder(folder: str | Path) -> list[Path]:
    """Create a folder, and each missing folder above it, readable by its owner only. Returns those created.

    Mode 0700 on POSIX, whatever the umask leaves (it only takes bits away).
    Path.mkdir(parents=True) would give the folders above it the default mode
    instead. A folder that exists is left as it is. Raises OSError.
    """
    missing: list[Path] = []
    current = Path(folder)
    while not current.is_dir() and current.parent != current and len(missing) < MAX_FOLDERS_CREATED:
        missing.append(current)
        current = current.parent
    created = []
    for path in reversed(missing):
        try:
            path.mkdir(mode=PRIVATE_FOLDER_MODE)
        except FileExistsError:
            if not path.is_dir():
                raise
            continue
        created.append(path)
    return created

if sys.platform == "win32":
    import msvcrt

    def lock_file(handle: BinaryIO, timeout: float | None = None) -> None:
        """Wait for, and take, the lock on an open file. Raises OSError after `timeout` seconds
        (LOCK_TIMEOUT_SECONDS when None).

        Polls with short pauses instead of using LK_LOCK, which retries only
        once a second: with a few processes taking turns, a waiter could miss
        ten turns in a row and fail although each holds the lock for a moment.
        """
        deadline = time.monotonic() + (LOCK_TIMEOUT_SECONDS if timeout is None else timeout)
        pause = 0.001
        while True:
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, MAX_LOCK_PAUSE_SECONDS)

    def unlock_file(handle: BinaryIO) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def lock_file(handle: BinaryIO, timeout: float | None = None) -> None:
        """Wait for, and take, the lock on an open file.

        timeout: None waits as long as it takes; a number of seconds polls,
        and raises OSError (TimeoutError) when the lock is not had by then.
        """
        if timeout is None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            return
        deadline = time.monotonic() + timeout
        pause = 0.001
        while True:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"the lock was not free within {timeout:g} seconds") from None
            time.sleep(pause)
            pause = min(pause * 2, MAX_LOCK_PAUSE_SECONDS)

    def unlock_file(handle: BinaryIO) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


# ---- paths that lead elsewhere (repo_scan, and the hooks' write tools) ----------------------------

MAX_LINK_HOPS = 40  # as many links in a row as Linux follows


def names_a_share(path: str) -> bool:
    """Whether a path names a network share or a device (//host/share, //./pipe/x, //?/UNC/host/share, with
    either slash): on Windows, resolving one opens a connection to its host, which can hand it the user's
    credentials. A long local path (//?/C:/x) is no share."""
    forward = path.replace("\\", "/")
    if forward.startswith(("//?/", "/??/")) and forward[5:6] == ":" and forward[4:5].isalpha():
        return False
    return forward.startswith(("//", "/??/"))


def through_a_share(path: str) -> bool:
    """Whether resolving a path would go to a network share or a device: the path names one, or a link on
    its way leads to one. Each link is read, never followed, so nothing is opened to tell; too many links
    in a row count as leading to one."""
    if names_a_share(path):
        return True
    drive, rest = os.path.splitdrive(os.path.abspath(path))
    names, current, hops = [name for name in rest.replace(os.sep, "/").split("/") if name], drive + os.sep, 0
    while names:
        name = names.pop(0)
        step = os.path.dirname(current) if name == ".." else current if name == "." else os.path.join(current, name)
        try:
            if name in (".", "..") or not os.path.islink(step):
                current = step
                continue
            target = os.readlink(step)
        except (OSError, ValueError):
            return False  # nothing there: resolving it opens nothing either
        hops += 1
        if hops > MAX_LINK_HOPS or names_a_share(target):
            return True
        if target.replace("\\", "/").startswith(("//?/", "/??/")):
            target = target[4:]  # a long local path
        drive, rest = os.path.splitdrive(os.path.abspath(os.path.join(os.path.dirname(step), target)))
        names = [name for name in rest.replace(os.sep, "/").split("/") if name] + names
        current = drive + os.sep
    return False


def real_path(path: str) -> str:
    """os.path.realpath, but never through a network share or a device (ValueError then, as for a path
    realpath cannot take)."""
    if through_a_share(path):
        raise ValueError("the path leads to a network share or a device")
    return os.path.realpath(path)


class NotARegularFile(OSError):
    """What read_regular_file was given is a folder, a named pipe, a device: anything but a regular file."""


def read_regular_file(path: str | Path, limit: int) -> bytes:
    """The first `limit` + 1 bytes of a regular file (more than `limit` of them: the file is larger than that).

    NotARegularFile for anything else, FileNotFoundError when nothing is
    there, OSError when it cannot be read. Opened without waiting (O_NONBLOCK
    where there is one) and looked at once open: a named pipe put where the
    file belongs would hold a plain open() until somebody wrote to it, and a
    device such as /dev/zero never ends.
    """
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    handle = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise NotARegularFile(f"{path} is not a regular file")
        with os.fdopen(handle, "rb", closefd=False) as stream:
            return stream.read(limit + 1)
    finally:
        os.close(handle)


@contextmanager
def locked(path: str | Path, timeout: float | None = None) -> Iterator[None]:
    """Hold the lock on the file at `path` (created if missing) for the duration of a `with` block.

    For a separate lock file next to the data it protects. The data file can
    then be replaced atomically (os.replace) while the lock is held, which is
    not possible with a lock on the data file itself.

    timeout: how long to wait for the lock before OSError; None keeps each
    system's default (LOCK_TIMEOUT_SECONDS on Windows, no limit elsewhere).
    """
    with open(path, "ab") as handle:
        lock_file(handle, timeout)
        try:
            yield
        finally:
            unlock_file(handle)


class FileChanged(OSError):
    """replace_file did not replace the file: `unchanged` said it changed after it was read."""


def replace_file(path: str | Path, data: bytes, keep_mode: bool = False,
                 unchanged: Callable[[], bool] | None = None) -> None:
    """Replace the file at `path` with `data` in one step. Raises OSError.

    The data goes to a new temporary file beside it, with a name of its own
    (two writers never share one), flushed to disk, then moved into place
    with os.replace: a crash leaves the old file or the new one, never half
    of one. The move is tried again for a moment when Windows refuses it
    (PermissionError). If anything fails, the temporary file is removed.
    The new file can be read by its owner only (0600 on POSIX), unless
    keep_mode copies the permissions of the file it replaces.

    unchanged, if given, is asked just before each move whether the file is
    still as the caller read it; when it is not, nothing is replaced and
    FileChanged is raised. Another program can still write the file between
    that look and the move, but the window is the move's own, not the time
    taken to write and flush the new data.
    """
    path = Path(path)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=_TEMPORARY_SUFFIX)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if keep_mode:
            try:
                shutil.copymode(path, temporary)
            except OSError:  # no file to copy them from yet
                pass
        for attempt in range(REPLACE_ATTEMPTS):
            if unchanged is not None and not unchanged():
                raise FileChanged(f"{path} changed after it was read")
            try:
                os.replace(temporary, path)
                return
            except PermissionError:
                if attempt == REPLACE_ATTEMPTS - 1:
                    raise
                time.sleep(REPLACE_PAUSE_SECONDS)
    finally:
        if os.path.exists(temporary):
            try:
                os.chmod(temporary, stat.S_IWRITE)
                os.remove(temporary)
            except OSError:
                pass
