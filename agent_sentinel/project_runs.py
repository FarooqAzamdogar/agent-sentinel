"""What a project's own build files run as a side effect of an ordinary command: for `agent-sentinel trust`.

`repo_scan` reads the files of coding agents. A folder also holds files that no agent loads and that still
make a program run when a person or an agent types something everyday in it:

  * `package.json`: the scripts a package manager runs by itself at `npm install` (INSTALL_SCRIPTS);
  * `setup.py`: `pip install .` runs it as a program;
  * a Makefile's `$(shell ...)` and `NAME != command`: make runs them while it reads the file, whatever
    target is asked for, and with `-n` as well;
  * git hooks kept in the folder: husky's scripts (`.husky/`), a `.pre-commit-config.yaml`, a lefthook file.
    They run at `git commit` once the hooks are installed, which an install script often does;
  * `.gitmodules`: a submodule whose address runs a program (`ext::`, `fd::`), starts with a dash, or is a
    file path, and a submodule's `update` set to a command.

`find(folder)` lists them, for `trust` and for `scan-repo --build-files` (repo_scan.scan_repository with
build_files=True, which makes findings of them: the rules are rows of repo_scan.RULES). Nothing is run, no
link is followed, and a file is read as text only. The scripts are not read here: repo_scan reads the commands with the command reader, and the shell scripts
they name and husky's scripts line by line (repo_scan._add_build_files). A script in another language (what
`node tools/setup.js` does) is named and not read. The YAML of a
pre-commit configuration is matched by line, not parsed. A folder that has none of these still runs whatever
a person types in it: `npm test` and `make` run what the folder says, and are not listed because they are
asked for.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field

from . import jsonutil, repo_scan
from .repo_scan import GitConfigError, git_config_entries
from .textutil import printable

# The scripts npm, pnpm, yarn and bun run by themselves when a folder's packages are installed
# (docs.npmjs.com/cli/using-npm/scripts, "Life Cycle Operation Order": npm install).
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
PACKAGE_FILE = "package.json"
SETUP_FILE = "setup.py"
MAKEFILES = ("makefile", "gnumakefile")  # compared in lower case: make looks for GNUmakefile, makefile, Makefile
PRE_COMMIT_FILES = (".pre-commit-config.yaml", ".pre-commit-config.yml")
LEFTHOOK_FILES = ("lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".lefthook.yaml", "lefthook.toml",
                  ".lefthook.toml", "lefthook.json", ".lefthook.json")
HUSKY_FOLDER = ".husky"
SUBMODULES_FILE = ".gitmodules"
# The events git runs a hook at (git-scm.com/docs/githooks), which is what husky names its scripts after.
GIT_HOOKS = frozenset({
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit", "prepare-commit-msg",
    "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push", "pre-auto-gc",
    "post-rewrite", "sendemail-validate", "post-index-change", "reference-transaction",
})
# Folders that hold other people's packages or version control's own files: not the project's build files.
NOT_ENTERED = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".nox", "site-packages"})
MAX_DEPTH = 8  # folders below the one asked about
MAX_FOLDERS = 5_000
MAX_FILE_BYTES = 1_048_576
MAX_LINES = 20_000  # of a Makefile or a pre-commit configuration
MAX_PER_FILE = 20  # places reported for one file; one more line says how many were left out
MAX_NOT_READ = 50

# The rules of this module, with what each means: the rows of repo_scan.RULES that begin with "project.".
RULES: dict[str, str] = {rule.id: rule.summary for rule in repo_scan.RULES
                         if rule.id.startswith(repo_scan.BUILD_RULES)}

_MAKE_SHELL = re.compile(r"\$[({]shell\s")
_MAKE_SHELL_COMMAND = re.compile(r"\$[({]shell\s+([^)}]*)")  # the words up to the first closing bracket
_MAKE_ASSIGNED = re.compile(r"^[A-Za-z0-9_.-]+\s*!=")
_YAML_REPO = re.compile(r"^\s*-?\s*repo:\s*['\"]?([^'\"#\s]+)")
_YAML_ENTRY = re.compile(r"^\s*-?\s*entry:\s*(.+?)\s*$")
_RUNS_A_PROGRAM = ("ext::", "fd::")
_LOCAL_PATH = re.compile(r"^(file:|/|~|[A-Za-z]:[\\/]|\\\\)")


@dataclass(frozen=True)
class Runs:
    """One place a build file makes a program run. `rule` is a key of RULES; `file` has forward slashes."""

    rule: str
    level: str
    message: str
    file: str
    line: int | None = None
    command: str | None = None  # the command line it runs, where the file gives one: for the command reader
    script: bool = False  # the file is itself the script that runs (a husky script)


@dataclass(frozen=True)
class NotRead:
    file: str
    why: str


@dataclass
class Found:
    runs: list[Runs] = field(default_factory=list)
    files: int = 0  # build files looked at
    digests: dict[str, str] = field(default_factory=dict)  # the SHA-256 of each one that could be read
    not_read: list[NotRead] = field(default_factory=list)  # the first MAX_NOT_READ
    not_read_count: int = 0

    def skip(self, file: str, why: str) -> None:
        self.not_read_count += 1
        if len(self.not_read) < MAX_NOT_READ:
            self.not_read.append(NotRead(file, why))


def _shown(text: object, limit: int = 160) -> str:
    return printable(str(text), limit=limit)


def _unquoted(value: str) -> str:
    """A YAML value without the one pair of quotes around the whole of it, if it has one."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"" and value[0] not in value[1:-1]:
        return value[1:-1]
    return value


def _line_of(text: str, needle: str) -> int | None:
    at = text.find(needle)
    return text.count("\n", 0, at) + 1 if at >= 0 else None


def _package_json(found: Found, file: str, text: str) -> None:
    try:
        document = jsonutil.loads(text)
    except (ValueError, RecursionError):
        found.skip(file, "not JSON this check reads, so its scripts were not checked")
        return
    scripts = document.get("scripts") if isinstance(document, dict) else None
    if scripts is None:
        return
    if not isinstance(scripts, dict):
        found.skip(file, "its \"scripts\" is not an object, so it was not checked")
        return
    for name in INSTALL_SCRIPTS:
        command = scripts.get(name)
        if command is None:
            continue
        if not isinstance(command, str):
            found.skip(file, f"its script \"{name}\" is not text, so it was not checked")
        elif command.strip():
            found.runs.append(Runs(
                "project.install-script", "medium",
                f"the package manager runs the script \"{name}\" by itself when this folder's packages are "
                f"installed (npm install, pnpm install, yarn, bun install): {_shown(command)}",
                file, _line_of(text, f'"{name}"'), command))


def _makefile(found: Found, file: str, lines: list[str]) -> None:
    count = 0
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("#") or not (_MAKE_SHELL.search(line) or _MAKE_ASSIGNED.match(line)):
            continue
        count += 1
        if count <= MAX_PER_FILE:
            called = _MAKE_SHELL_COMMAND.search(line)
            command = called.group(1) if called is not None else line.split("!=", 1)[1]
            found.runs.append(Runs(
                "project.make-shell", "medium",
                "make runs this command while it reads the file, whatever target is asked for, and with -n as "
                f"well: {_shown(stripped)}", file, number, command.strip() or None))
    if count > MAX_PER_FILE:
        found.runs.append(Runs("project.make-shell", "medium",
                               f"{count - MAX_PER_FILE} more such command(s) in this file, not named here", file))


def _pre_commit(found: Found, file: str, lines: list[str]) -> None:
    local = False
    remote: dict[str, None] = {}
    count = 0
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("#"):
            continue
        repo = _YAML_REPO.match(line)
        if repo is not None:
            local = repo.group(1) in ("local", "meta")
            if repo.group(1) not in ("local", "meta"):
                remote[repo.group(1)] = None
            continue
        entry = _YAML_ENTRY.match(line)
        if entry is not None and local:
            count += 1
            if count <= MAX_PER_FILE:
                found.runs.append(Runs(
                    "project.git-hook", "medium",
                    "pre-commit runs this command of the folder at a git commit, once `pre-commit install` was "
                    f"run here: {_shown(entry.group(1))}", file, number, _unquoted(entry.group(1))))
    if count > MAX_PER_FILE:
        found.runs.append(Runs("project.git-hook", "medium",
                               f"{count - MAX_PER_FILE} more command(s) of the folder in this file, not named here",
                               file))
    if remote:
        names = ", ".join(_shown(name, 80) for name in list(remote)[:5])
        more = f" and {len(remote) - 5} more" if len(remote) > 5 else ""
        found.runs.append(Runs(
            "project.git-hook", "low",
            f"pre-commit fetches hooks from {len(remote)} repositor{'y' if len(remote) == 1 else 'ies'} and runs "
            f"them at a git commit, once `pre-commit install` was run here: {names}{more}", file))


def _submodules(found: Found, file: str, text: str) -> None:
    try:
        entries = list(git_config_entries(text))
    except GitConfigError as problem:
        found.skip(file, f"git does not read its line {problem.line}, so it was not checked")
        return
    for section, name, key, value, line in entries:
        if section != "submodule" or value is None:
            continue
        shown = f"the submodule {_shown(name or '', 60)}"
        if key == "url" and value.lower().startswith(_RUNS_A_PROGRAM):
            found.runs.append(Runs("project.submodule", "high",
                                   f"{shown} has an address that makes git run a program when the submodule is "
                                   f"fetched: {_shown(value)}", file, line))
        elif key in ("url", "path") and value.startswith("-"):
            found.runs.append(Runs("project.submodule", "high",
                                   f"{shown} has a {key} that starts with a dash, which a git command can read as "
                                   f"an option: {_shown(value)}", file, line))
        elif key == "url" and _LOCAL_PATH.match(value):
            found.runs.append(Runs("project.submodule", "medium",
                                   f"{shown} is fetched from a path of this machine, not from a host: "
                                   f"{_shown(value)}", file, line))
        elif key == "update" and value.lstrip().startswith("!"):
            found.runs.append(Runs("project.submodule", "high",
                                   f"{shown} sets \"update\" to a command (git refuses it from this file; a copy "
                                   f"in .git/config runs): {_shown(value)}", file, line))


def _read(found: Found, path: str, file: str) -> str | None:
    """The text of a regular file of at most MAX_FILE_BYTES, or None with the reason noted."""
    try:
        status = os.lstat(path)
        if not stat.S_ISREG(status.st_mode):
            found.skip(file, "not a regular file (a link or a device), so it was not read")
            return None
        if status.st_size > MAX_FILE_BYTES:
            found.skip(file, f"larger than {MAX_FILE_BYTES} bytes, so it was not checked")
            return None
        with open(path, "rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
    except OSError as problem:
        found.skip(file, f"could not be read ({problem.__class__.__name__}), so it was not checked")
        return None
    found.digests[file] = hashlib.sha256(data).hexdigest()
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        found.skip(file, "not UTF-8 text, so it was not checked")
        return None


def _note(found: Found, path: str, file: str) -> None:
    """Count a build file that is reported and not read, with its SHA-256 when it is a regular file of a size
    this module reads: the hash is what an accepted finding and a base file hold it to."""
    found.files += 1
    try:
        status = os.lstat(path)
        if stat.S_ISREG(status.st_mode) and status.st_size <= MAX_FILE_BYTES:
            with open(path, "rb") as stream:
                found.digests[file] = hashlib.sha256(stream.read(MAX_FILE_BYTES + 1)).hexdigest()
    except OSError:
        pass


def _lines(found: Found, file: str, text: str) -> list[str]:
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        found.skip(file, f"it holds more than {MAX_LINES} lines, so only part of it was checked")
    return lines[:MAX_LINES]


def _check_file(found: Found, path: str, file: str, name: str) -> None:
    lowered = name.lower()
    if name == PACKAGE_FILE:
        reader = _package_json
    elif name == SUBMODULES_FILE:
        reader = _submodules
    elif lowered in MAKEFILES or lowered in PRE_COMMIT_FILES:
        reader = None
    elif name == SETUP_FILE:
        _note(found, path, file)
        found.runs.append(Runs("project.setup-script", "low",
                               "pip runs this file as a program when the folder is installed or built (pip install "
                               "., python -m build). This check does not read it", file))
        return
    elif lowered in LEFTHOOK_FILES:
        _note(found, path, file)
        found.runs.append(Runs("project.git-hook", "low",
                               "lefthook runs the commands this file names at a git commit or push, once `lefthook "
                               "install` was run here. This check does not read it", file))
        return
    else:
        return
    found.files += 1
    text = _read(found, path, file)
    if text is None:
        return
    if reader is not None:
        reader(found, file, text)
    elif lowered in MAKEFILES:
        _makefile(found, file, _lines(found, file, text))
    else:
        _pre_commit(found, file, _lines(found, file, text))


def _husky(found: Found, path: str, file: str) -> None:
    """husky's scripts: each file of `.husky` that has a git hook's name."""
    try:
        with os.scandir(path) as entries:
            names = sorted(entry.name for entry in entries if entry.name in GIT_HOOKS
                           and entry.is_file(follow_symlinks=False))
    except OSError as problem:
        found.skip(file, f"could not be listed ({problem.__class__.__name__}), so it was not checked")
        return
    for name in names:
        _note(found, os.path.join(path, name), f"{file}/{name}")
        found.runs.append(Runs("project.git-hook", "medium",
                               f"git runs this script at its \"{name}\" event once husky is installed, which the "
                               "\"prepare\" script of package.json usually does at npm install",
                               f"{file}/{name}", script=True))


def find(folder: str) -> Found:
    """The places the build files of `folder` make a program run, in the order of their paths."""
    found = Found()
    waiting = [(folder, "", 0)]
    folders = 0
    while waiting:
        path, relative, depth = waiting.pop()
        folders += 1
        if folders > MAX_FOLDERS:
            found.skip(relative or ".", f"more than {MAX_FOLDERS} folders, so the rest was not checked")
            break
        try:
            with os.scandir(path) as entries:
                listed = sorted(entries, key=lambda entry: entry.name)
        except OSError as problem:
            found.skip(relative or ".", f"could not be listed ({problem.__class__.__name__}), so it was not checked")
            continue
        for entry in listed:
            file = f"{relative}/{entry.name}" if relative else entry.name
            try:
                is_folder = entry.is_dir(follow_symlinks=False)
                # A junction of Windows is a folder that is somewhere else: it is no symbolic link to is_dir.
                attributes = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
                if is_folder and attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
                    continue
            except OSError:
                is_folder = False
            if not is_folder:
                _check_file(found, entry.path, file, entry.name)
            elif entry.name == HUSKY_FOLDER:
                _husky(found, entry.path, file)
            elif entry.name.lower() not in NOT_ENTERED:
                if depth >= MAX_DEPTH:
                    found.skip(file, f"more than {MAX_DEPTH} folders deep, so it was not entered")
                else:
                    waiting.append((entry.path, file, depth + 1))
    found.runs.sort(key=lambda runs: (runs.file, runs.line or 0))
    return found
