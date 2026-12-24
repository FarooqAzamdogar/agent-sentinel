"""The credential files a `git add` of everything would stage: for a command section's "staging": "read".

"git add -A" names no file, and what it stages is whatever lies in the folder: a `.env` with the database's
password that nobody listed in `.gitignore`, a private key copied in for a test. The commit after it carries
the file into the repository's history and the push publishes it; the line above reads as a command of no
class. With `staging`, such a line is read against the folder: the files it would stage are walked, the ones
git ignores are left out, and one that holds a credential makes the command a read of a credential file
(`secret_read`), which is what git does with it: the commit after it carries the file into the repository's
history, and the push publishes it. Another guard records the same of these lines ("for `git add
-A`, `git add .` and `git commit -a` it records ... credential_paths", nah's documentation as a research pass
relayed it on 2026-12-23).

Read: `git add` with -A, --all, --no-ignore-removal, ".", "*", ":/" or a folder of the working tree, in the
folder the line starts in (run_as) or the one its `-C` names. `--force` (-f) stages ignored files too, so
then nothing is left out. Not read: `git add -u` and `git commit -a`, which stage only files git already
tracks (they are in the repository already), a line whose paths are built from a variable, and `git stash`.

Which files count is decided here, by name and then by what the file holds, since a name alone cries wolf (an
`.npmrc` that only names a registry is committed everywhere):

  * a private key by its first line ("-----BEGIN ... PRIVATE KEY-----"), in a file named as ssh names its
    keys or ending .pem or .key;
  * a key store by its ending (.p12, .pfx, .jks, .keystore but not Android's debug.keystore, .kdbx, .ovpn);
  * `.env` and `.env.NAME` (not .example, .sample, .template, .dist) with a value under a name that says
    secret (KEY, TOKEN, SECRET, PASSWORD ...);
  * `.npmrc` with an _authToken, _auth or _password; `.pypirc`, `.netrc`, `_netrc` with a password;
    `.git-credentials`, `.pgpass` and `.htpasswd` with any line; `.aws/credentials`, `.docker/config.json`
    with an "auth", `.kube/config` with a token or a key, and an agent's own sign-in file.

Which files git ignores is told without running git, from the patterns of the `.gitignore` files from the
repository's top down to each folder walked, of `.git/info/exclude`, and of the person's own excludes file
(`core.excludesFile` of ~/.gitconfig when it is written there plainly, else ~/.config/git/ignore), read as
gitignore(5) describes them: "#" and blank lines, "!" to take a file back, a "/" at the start or inside to
tie a pattern to its folder, one at the end for folders only, "*", "?", "[a-z]" and "**". A later pattern
wins over an earlier one, a deeper file over one above it, and nothing below an ignored folder is looked at.
Not known here: a file git already tracks (a tracked credential is staged again when it changed, and is
reported; an ignored one that was added with --force once is not), `export-ignore` and other attributes, a
repository whose working tree is elsewhere (core.worktree), and sparse checkouts.

Bounds: MAX_ENTRIES entries and MAX_DEPTH folders deep in one walk, MAX_IGNORE_FILES files of patterns of at
most MAX_IGNORE_BYTES each, MAX_FILE_BYTES read of a file to see what it holds, no link followed. A walk cut
short says nothing of the rest: the finding is made of what was seen.
"""

from __future__ import annotations

import os
import re
import stat

from . import commands
from .commands import Reading

MAX_ENTRIES = 20_000
MAX_DEPTH = 12
MAX_IGNORE_FILES = 200
MAX_IGNORE_BYTES = 256 * 1024
MAX_PATTERNS = 5_000
MAX_PATTERN_CHARS = 512
MAX_FILE_BYTES = 64 * 1024
MAX_NAMED = 2  # files named in one finding, whose text the reader keeps short
MAX_NAME_SHOWN = 28  # characters of each name
GIT_FOLDER = ".git"
IGNORE_FILE = ".gitignore"

_KEY_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"})
_KEY_ENDINGS = (".pem", ".key")
_KEY_STORE_ENDINGS = (".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ovpn")
_NOT_A_KEY_STORE = "debug.keystore"
_EXAMPLE_ENDINGS = (".example", ".sample", ".template", ".dist")
_PRIVATE_KEY = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_SECRET_NAME = re.compile(
    rb"(?mi)^[ \t]*(?:export[ \t]+)?[A-Z0-9_.-]*(?:KEY|TOKEN|SECRET|PASSW(?:OR)?D|PASS|PWD|CREDENTIAL|PRIVATE|AUTH"
    rb"|DSN|DATABASE_URL|CONNECTION_STRING)[A-Z0-9_.-]*[ \t]*[=:][ \t]*[\"']?[^\s\"'#]{4}")
_NPM_SECRET = re.compile(rb"(?mi)^[^#;\n]*(?::|^)_(?:authToken|auth|password)[ \t]*=[ \t]*\S")
_PASSWORD_LINE = re.compile(rb"(?mi)^[ \t]*(?:password|login|machine)\b.{0,200}\S")
_ANY_LINE = re.compile(rb"(?m)^[ \t]*[^#\s]")
_DOCKER_AUTH = re.compile(rb"\"auths?\"\s*:\s*[\"{]")
_KUBE_SECRET = re.compile(rb"(?mi)^\s*(?:token|client-key-data|password)\s*:\s*\S")
# A file told by the two last parts of its path (lowercased), with what it must hold.
_IN_FOLDER = {
    (".aws", "credentials"): _ANY_LINE, (".docker", "config.json"): _DOCKER_AUTH, (".kube", "config"): _KUBE_SECRET,
    (".claude", ".credentials.json"): _ANY_LINE, (".codex", "auth.json"): _ANY_LINE,
    (".gemini", "oauth_creds.json"): _ANY_LINE, (".qwen", "oauth_creds.json"): _ANY_LINE,
}
# A file told by its name alone, with what it must hold.
_BY_NAME = {
    ".npmrc": _NPM_SECRET, ".pypirc": _PASSWORD_LINE, ".netrc": _PASSWORD_LINE, "_netrc": _PASSWORD_LINE,
    ".git-credentials": _ANY_LINE, ".pgpass": _ANY_LINE, ".htpasswd": _ANY_LINE, ".vault-token": _ANY_LINE,
}
_ALL_OPTIONS = frozenset({"-A", "--all", "--no-ignore-removal"})
_GIT_VALUE_OPTIONS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path",
                                "--super-prefix", "--config-env", "--attr-source"})
_ADD_VALUE_OPTIONS = frozenset({"--chmod", "--pathspec-from-file"})
_EXCLUDES_SETTING = re.compile(r"(?mi)^[ \t]*excludesfile[ \t]*=[ \t]*\"?([^\"\r\n#;]{1,400}?)\"?[ \t]*\r?$")


def holds_a_credential(path: str, name: str, folder_name: str) -> bool:
    """Whether a file is a credential by its name and, where the name alone is not enough, by what it holds
    (see the module docstring). `name` and `folder_name` are lowercased. A file that cannot be read is none."""
    wanted: re.Pattern[bytes] | None
    if name.endswith(_EXAMPLE_ENDINGS):
        return False
    if name.endswith(_KEY_STORE_ENDINGS):
        return name != _NOT_A_KEY_STORE
    if name in _KEY_NAMES or name.endswith(_KEY_ENDINGS):
        wanted = _PRIVATE_KEY
    elif name == ".env" or name.startswith(".env."):
        wanted = _SECRET_NAME
    elif (folder_name, name) in _IN_FOLDER:
        wanted = _IN_FOLDER[folder_name, name]
    else:
        wanted = _BY_NAME.get(name)
    if wanted is None:
        return False
    try:
        status = os.lstat(path)
        if not stat.S_ISREG(status.st_mode):
            return False
        with open(path, "rb") as file:
            return wanted.search(file.read(MAX_FILE_BYTES)) is not None
    except OSError:
        return False


def _pattern(line: str) -> tuple[str, bool, bool] | None:
    """(a regular expression for the path below the pattern's own folder, whether it takes a file back,
    whether it is for folders only) of one line of a gitignore file; None for a line that is no pattern."""
    line = line.rstrip("\r\n")
    while line.endswith(" ") and not line.endswith("\\ "):
        line = line[:-1]
    if not line or line.startswith("#") or len(line) > MAX_PATTERN_CHARS:
        return None
    negated = line.startswith("!")
    if negated:
        line = line[1:]
    elif line.startswith(("\\#", "\\!")):
        line = line[1:]
    folders_only = line.endswith("/")
    line = line.rstrip("/") if folders_only else line
    if not line:
        return None
    anchored = "/" in line
    line = line.lstrip("/")
    out: list[str] = [] if anchored else ["(?:.*/)?"]
    at = 0
    while at < len(line):
        char = line[at]
        if char == "*":
            stars = len(line) - len(line[at:].lstrip("*")) - at
            before_slash = at == 0 or line[at - 1] == "/"
            after = at + stars
            if stars >= 2 and before_slash and line[after:after + 1] == "/":
                out.append("(?:.*/)?")  # "**/": any folders, or none
                at = after + 1
                continue
            if stars >= 2 and before_slash and after == len(line):
                out.append(".*")  # a "/**" at the end: everything inside
                at = after
                continue
            out.append("[^/]*")
            at = after
        elif char == "?":
            out.append("[^/]")
            at += 1
        elif char == "[":
            end = line.find("]", at + 2)  # a "]" right after "[" or "[!" stands for itself
            if end == -1:
                out.append(re.escape(char))
                at += 1
                continue
            body = line[at + 1:end]
            negate = body[:1] in ("!", "^")
            body = body[1:] if negate else body
            out.append("[" + ("^/" if negate else "") + body.replace("\\", "\\\\").replace("[", "\\[") + "]")
            at = end + 1
        elif char == "\\" and at + 1 < len(line):
            out.append(re.escape(line[at + 1]))
            at += 2
        else:
            out.append(re.escape(char))
            at += 1
    return "".join(out), negated, folders_only


class IgnoreRules:
    """The ignore patterns that hold in a walk, in the order git weighs them: the last one that matches wins."""

    def __init__(self) -> None:
        self.rules: list[tuple[str, re.Pattern[str], bool, bool]] = []  # (the folder it is tied to, ...)
        self.files_read = 0
        self.flags = re.IGNORECASE if os.name == "nt" else 0  # as core.ignorecase is where names fold

    def add_file(self, path: str, base: str) -> None:
        """Take the patterns of one file; `base` is the folder they are tied to, as a path from the top of
        the repository with forward slashes ("" for the top)."""
        if self.files_read >= MAX_IGNORE_FILES or len(self.rules) >= MAX_PATTERNS:
            return
        try:
            status = os.lstat(path)
            if not stat.S_ISREG(status.st_mode):
                return
            with open(path, "rb") as file:
                text = file.read(MAX_IGNORE_BYTES).decode("utf-8", "replace")
        except OSError:
            return
        self.files_read += 1
        for line in text.split("\n"):
            read = _pattern(line)
            if read is None or len(self.rules) >= MAX_PATTERNS:
                continue
            try:
                self.rules.append((base, re.compile(read[0], self.flags), read[1], read[2]))
            except re.error:
                continue  # a bracket this reading cannot make sense of: git passes such a pattern over too

    def ignored(self, relative: str, is_folder: bool) -> bool:
        """Whether git ignores a path (from the top of the repository, forward slashes), given that no folder
        above it is ignored."""
        result = False
        for base, pattern, negated, folders_only in self.rules:
            if folders_only and not is_folder:
                continue
            if base:
                if not relative.startswith(base + "/"):
                    continue
                below = relative[len(base) + 1:]
            else:
                below = relative
            if pattern.fullmatch(below):
                result = not negated
        return result


def _excludes_file() -> str | None:
    """The person's own file of ignore patterns: core.excludesFile where ~/.gitconfig writes it plainly, else
    git's default place."""
    home = os.path.expanduser("~")
    try:
        with open(os.path.join(home, ".gitconfig"), "rb") as file:
            found = _EXCLUDES_SETTING.search(file.read(MAX_IGNORE_BYTES).decode("utf-8", "replace"))
    except OSError:
        found = None
    if found is not None:
        return os.path.expanduser(found.group(1).strip())
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    return os.path.join(base, "git", "ignore")


def repository_top(folder: str) -> str | None:
    """The nearest folder at or above `folder` that holds a `.git`; None when there is none."""
    current = os.path.abspath(folder)
    for _ in range(64):
        if os.path.lexists(os.path.join(current, GIT_FOLDER)):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent
    return None


def swept_in(folder: str, starts: list[str], forced: bool = False) -> list[str]:
    """The credential files a `git add` of `starts` (folders, or files, from `folder`) would stage, as paths
    from the repository's top with forward slashes, in the order of the walk. [] where `folder` is in no
    repository. With `forced` no ignore pattern is used (git add --force)."""
    top = repository_top(folder)
    if top is None:
        return []
    rules = IgnoreRules()
    if not forced:
        excludes = _excludes_file()
        if excludes:
            rules.add_file(excludes, "")
        rules.add_file(os.path.join(top, GIT_FOLDER, "info", "exclude"), "")
    loaded: set[str] = set()

    def load(relative: str) -> None:
        if not forced and relative not in loaded:
            loaded.add(relative)
            rules.add_file(os.path.join(top, *relative.split("/"), IGNORE_FILE) if relative
                           else os.path.join(top, IGNORE_FILE), relative)

    found: list[str] = []
    left = MAX_ENTRIES
    for start in starts:
        begin = os.path.normpath(os.path.join(folder, start))
        try:
            relative = os.path.relpath(begin, top).replace(os.sep, "/")
        except ValueError:
            continue  # another drive
        if relative == ".":
            relative = ""
        if relative.startswith("../") or relative == "..":
            continue  # outside the repository
        # The patterns of every folder from the top down to the start, and whether one of them is ignored.
        load("")
        parts = relative.split("/") if relative else []
        skip = False
        for depth in range(1, len(parts) + 1):
            above = "/".join(parts[:depth])
            is_folder = depth < len(parts) or os.path.isdir(begin)
            if parts[depth - 1] == GIT_FOLDER or rules.ignored(above, is_folder):
                skip = True
                break
            if is_folder:
                load(above)
        if skip:
            continue
        if not os.path.isdir(begin):
            name = os.path.basename(begin).lower()
            if holds_a_credential(begin, name, os.path.basename(os.path.dirname(begin)).lower()):
                found.append(relative)
            continue
        waiting = [(begin, relative, 0)]
        while waiting and left > 0:
            path, below, depth = waiting.pop()
            try:
                with os.scandir(path) as listed:
                    entries = sorted(listed, key=lambda entry: entry.name)
            except OSError:
                continue
            folder_name = os.path.basename(path).lower()
            inner = []
            for entry in entries:
                left -= 1
                if left <= 0:
                    break
                name = f"{below}/{entry.name}" if below else entry.name
                try:
                    is_folder = entry.is_dir(follow_symlinks=False)
                    is_file = entry.is_file(follow_symlinks=False)
                except OSError:
                    continue
                if entry.name == GIT_FOLDER or rules.ignored(name, is_folder):
                    continue
                if is_folder:
                    if depth < MAX_DEPTH and not os.path.lexists(os.path.join(entry.path, GIT_FOLDER)):
                        inner.append((entry.path, name, depth + 1))  # a repository inside is its own
                elif is_file and holds_a_credential(entry.path, entry.name.lower(), folder_name):
                    found.append(name)
            for item in reversed(inner):
                load(item[1])
                waiting.append(item)
    return list(dict.fromkeys(found))


def _add_of_everything(command: commands._Command) -> tuple[list[str], bool] | None:
    """(the folders and files a `git add` stages whole, whether it stages ignored files too) when a simple
    command is a `git add` that names folders or everything; None for any other command."""
    if command.program != "git":
        return None
    words = list(command.words)
    at = 0
    while at < len(words) and words[at].startswith("-"):  # git's own options, before the subcommand
        at += 2 if words[at] in _GIT_VALUE_OPTIONS else 1
    if words[at:at + 1] != ["add"]:
        return None
    starts: list[str] = []
    everything = forced = False
    paths_only = False
    rest = words[at + 1:]
    index = 0
    while index < len(rest):
        word = rest[index]
        index += 1
        if not paths_only and word == "--":
            paths_only = True
        elif not paths_only and word.startswith("-"):
            if word in _ALL_OPTIONS:
                everything = True
            elif word in ("-f", "--force") or (not word.startswith("--") and "f" in word[1:]):
                forced = True
            elif word in ("-u", "--update", "-p", "--patch", "-i", "--interactive", "-n", "--dry-run"):
                return None  # tracked files only, a person choosing, or nothing staged at all
            elif word in _ADD_VALUE_OPTIONS:
                index += 1
            if not word.startswith("--") and "A" in word[1:]:
                everything = True
        elif word in (".", "*", ":/", "./", "./*"):
            starts.append(".")
        elif commands._AN_EXPANSION.search(word) or "\x00" in word:
            return None  # a path built from a variable: not known here
        else:
            starts.append(word.rstrip("/\\") or ".")
    if everything and not starts:
        starts = ["."]
    return (starts, forced) if starts else None


def with_staging(reading: Reading, text: str, folder: str) -> Reading:
    """A reading with `secret_read` added for each `git add` of the line that would stage a credential file
    (see above). Nothing is added where the folder is not known, or is in no repository."""
    where = "" if folder == commands._UNKNOWN else folder
    if not where or "add" not in text:
        return reading
    try:
        simple = commands._read(text, "bash", commands._Budget(), 0)
    except (commands.Unreadable, ValueError, RecursionError):
        return reading
    found = list(reading.findings)
    for command in simple:
        wanted = _add_of_everything(command)
        if wanted is None:
            continue
        starts, forced = wanted
        base = where
        for moved in command.chdir:
            if commands._AN_EXPANSION.search(moved):
                base = ""
                break
            base = os.path.normpath(os.path.join(base, os.path.expanduser(moved)))
        if not base:
            continue
        # Only folders are walked, and a file is looked at only when its name says credential: a file named
        # on the line is the line's own doing, which the reader has judged already.
        starts = [start for start in starts if os.path.isdir(os.path.join(base, start))]
        swept = swept_in(base, starts, forced) if starts else []
        if not swept:
            continue
        names = ", ".join(repr(name if len(name) <= MAX_NAME_SHOWN else "..." + name[3 - MAX_NAME_SHOWN:])
                          for name in swept[:MAX_NAMED])
        more = f" and {len(swept) - MAX_NAMED} more" if len(swept) > MAX_NAMED else ""
        how = "ignored or not (--force)" if forced else "that git does not ignore"
        found.append(commands._finding(
            commands.SECRET_READ, command, f"stages {len(swept)} credential file(s) {how}: {names}{more}"))
    return Reading(tuple(found)) if len(found) > len(reading.findings) else reading
