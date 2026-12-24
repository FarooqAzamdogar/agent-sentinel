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
    file path, and a submodule's `update` set to a command;
  * `pyproject.toml`: a build backend imported from the folder (`backend-path`), hatchling's custom hook, a
    poetry build script, a build requirement fetched from an address, and pdm's `pre_install` and
    `post_install` scripts; `hatch.toml` for the same hook;
  * `composer.json`: the scripts Composer runs by itself at `composer install` and `update` (COMPOSER_SCRIPTS),
    and `allow-plugins` set to true;
  * Cargo: a `build.rs` and a procedural macro, which cargo and rust-analyzer run, and the keys of
    `.cargo/config.toml` that name a program cargo runs (CARGO_SETTINGS);
  * the wrappers of Gradle and Maven, when they download what they run from another host than the tool's own,
    and Maven's `.mvn/extensions.xml`;
  * build files that are programs: `settings.gradle`, a `Gemfile`, a `Podfile`, `Package.swift`, `mix.exs`;
  * the dependencies of `package.json`, `pyproject.toml` and pip's requirements files that are named one
    slip away from a well-known package, or from another dependency of the same file at the same version
    (dependency_names.py): installing the folder's packages fetches and runs whatever has that name.

`find(folder)` lists them, for `trust` and for `scan-repo --build-files` (repo_scan.scan_repository with
build_files=True, which makes findings of them: the rules are rows of repo_scan.RULES). Nothing is run, no
link is followed, and a file is read as text only. The scripts are not read here: repo_scan reads the commands
with the command reader, and the shell scripts they name and husky's scripts line by line
(repo_scan._add_build_files). A script in another language (what `node tools/setup.js` does) is matched for a
few patterns there, not read as a program. The YAML of a pre-commit configuration and every TOML file are
matched by line, not parsed. A folder that has none of these still runs whatever a person types in it: `npm
test` and `make` run what the folder says, and are not listed because they are asked for.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field

from . import dependency_names, jsonutil, repo_scan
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
PYPROJECT_FILE = "pyproject.toml"
HATCH_FILE = "hatch.toml"
# The scripts pdm runs by itself at `pdm install` (pdm-project.org/en/latest/usage/scripts/, "Hook Scripts").
PDM_INSTALL_SCRIPTS = ("pre_install", "post_install")
COMPOSER_FILE = "composer.json"
# The events Composer runs a root package's scripts at by itself, at composer install, update and
# create-project (getcomposer.org/doc/articles/scripts.md, "Event names"). "Only scripts defined in the root
# package's composer.json are executed", so these are the folder's own.
COMPOSER_SCRIPTS = ("pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump",
                    "post-autoload-dump", "pre-operations-exec", "post-root-package-install",
                    "post-create-project-cmd", "pre-package-install", "post-package-install", "pre-package-update",
                    "post-package-update", "pre-package-uninstall", "post-package-uninstall")
CARGO_FILE = "Cargo.toml"
CARGO_BUILD_SCRIPT = "build.rs"  # cargo's default: "build.rs in the root of a package" is its build script
CARGO_CONFIG_FILES = (".cargo/config.toml", ".cargo/config")
# The keys of a cargo configuration that name a program cargo runs, or another place it fetches packages from
# (doc.rust-lang.org/cargo/reference/config.html). Cargo reads the file of the folder it runs in and of every
# folder above, so a repository's file counts for every cargo command typed in it.
CARGO_SETTINGS = (
    (("build", "rustc-wrapper"), "cargo runs this program in place of the compiler, at every build"),
    (("build", "rustc-workspace-wrapper"), "cargo runs this program in place of the compiler for the folder's own "
                                           "packages, at every build"),
    (("build", "rustc"), "cargo runs this program as the compiler"),
    (("build", "rustdoc"), "cargo runs this program as rustdoc"),
    (("target", "*", "linker"), "cargo has this program run as the linker, at every build"),
    (("target", "*", "runner"), "cargo runs what it built through this program (cargo run, cargo test)"),
    (("registry", "credential-provider"), "cargo runs this program when it needs a registry's token"),
    (("registry", "global-credential-providers"), "cargo runs these programs when it needs a registry's token"),
    (("registries", "*", "credential-provider"), "cargo runs this program when it needs this registry's token"),
    (("source", "crates-io", "replace-with"), "cargo fetches the packages of crates.io from the source named here"),
)
GRADLE_WRAPPER = "gradle/wrapper/gradle-wrapper.properties"
MAVEN_WRAPPER = ".mvn/wrapper/maven-wrapper.properties"
MAVEN_EXTENSIONS = ".mvn/extensions.xml"
# The hosts a wrapper downloads its tool from when nobody changed it: Gradle's distributions
# (services.gradle.org/distributions, which sends on to downloads.gradle.org) and Maven Central with Apache's
# own download hosts.
GRADLE_HOSTS = frozenset({"services.gradle.org", "downloads.gradle.org"})
MAVEN_HOSTS = frozenset({"repo.maven.apache.org", "repo1.maven.org", "archive.apache.org", "dlcdn.apache.org",
                         "downloads.apache.org"})
WRAPPER_KEYS = ("distributionUrl", "wrapperUrl")
GRADLE_SETTINGS = ("settings.gradle", "settings.gradle.kts")
GRADLE_BUILDS = ("build.gradle", "build.gradle.kts")
# Build files that are programs in the language of their tool: the name, and who runs it when.
PROGRAM_FILES = {
    "Gemfile": "Bundler runs it as Ruby at bundle install and at every bundle exec",
    "Podfile": "CocoaPods runs it as Ruby at pod install",
    "Package.swift": "the Swift package manager compiles and runs it when the folder's packages are resolved, which "
                     "Xcode does when it opens the folder",
    "mix.exs": "mix runs it as Elixir at every mix command (mix deps.get)",
}
# pnpm's hooks file (pnpm.io/pnpmfile; its setting "pnpmfile", "The location of the local pnpmfiles", defaults
# to .pnpmfile.mjs, or .pnpmfile.cjs when there is none; read on 2026-12-23): JavaScript pnpm loads at an
# install, matched for the patterns a script is.
PNPM_FILES = (".pnpmfile.cjs", ".pnpmfile.mjs")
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
# A requirement that names where it is fetched from (PEP 508 "name @ address", or an address by itself).
_DIRECT_REQUIREMENT = re.compile(r"@\s*[A-Za-z][A-Za-z0-9+.-]*:|^\s*(?:git|hg|svn|bzr)\+|^\s*(?:https?|file):", re.I)
_PHP_CALLBACK = re.compile(r"[A-Za-z_\\][\w\\]*::\w+")  # "Vendor\\Class::method", which Composer calls as PHP
_PROPERTY = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*[=:\s]\s*(\S.*?)\s*$")
_ADDRESS = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://(?:[^/@\s]*@)?(\[[^\]]*\]|[^/:?#\s]*)")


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
    program: str | None = None  # a file of the folder in Python or JavaScript that is run: for the script patterns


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


def _toml_text(value: str) -> str | None:
    """The text of a TOML value as written, when it is one string; None for anything else."""
    value = value.strip()
    for quotes in ('"""', "'''"):
        if value.startswith(quotes) and value.endswith(quotes) and len(value) >= 6:
            return value[3:-3]
    if value[:1] not in "\"'":
        return None
    read = repo_scan.toml_value(value)
    return read if isinstance(read, str) and read != value else None


def _toml_strings(value: str) -> list[str]:
    """The strings of a TOML value as written: the one it is, or the members of an array."""
    text = _toml_text(value)
    if text is not None:
        return [text]
    return [found.group(1) if found.group(2) is None else found.group(2)
            for found in re.finditer(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'', value)] if value.startswith("[") else []


def _pyproject(found: Found, file: str, lines: list[str]) -> None:
    """pyproject.toml, matched line by line: what an installer runs of the folder itself at `pip install .`,
    `python -m build`, `poetry install` and `pdm install`."""
    tables: list[tuple[int, tuple[str, ...]]] = []
    keys = list(repo_scan.toml_keys(lines, tables))
    backend = next((_toml_text(value) for _, _, path, value in keys if path == ("build-system", "build-backend")),
                   None)
    hooks: dict[str, tuple[int, str | None]] = {}  # pdm's install scripts: (line, the command where one is given)
    hatch: int | None = None
    for number, path in tables:
        if hatch is None and _hatch_custom_hook(path):
            hatch = number
    for number, _, path, value in keys:
        if path == ("build-system", "backend-path"):
            found.runs.append(Runs(
                "project.build-backend", "medium",
                f"the build backend {_shown(backend or 'named here', 80)!r} is imported from this folder "
                f"(backend-path {_shown(value, 80)}), so pip runs the folder's own code when it is installed or "
                "built (pip install ., python -m build). This check does not read that code", file, number))
        elif path == ("build-system", "requires"):
            for requirement in _toml_strings(value):
                if _DIRECT_REQUIREMENT.search(requirement):
                    found.runs.append(Runs(
                        "project.build-backend", "medium",
                        "a build requirement is fetched from an address, not from the package index, and pip runs "
                        f"it when the folder is installed or built: {_shown(requirement)}", file, number))
        elif path in (("tool", "poetry", "build", "script"), ("tool", "poetry", "build")) and _toml_text(value):
            found.runs.append(Runs(
                "project.build-backend", "medium",
                f"poetry runs the folder's script {_shown(_toml_text(value), 80)!r} when the folder is built or "
                "installed (poetry install, pip install .). This check does not read it", file, number))
        elif hatch is None and _hatch_custom_hook(path):
            hatch = number
        elif path[:3] == ("tool", "pdm", "scripts") and len(path) in (4, 5) and path[3] in PDM_INSTALL_SCRIPTS:
            command = _toml_text(value) if len(path) == 4 or path[4] in ("cmd", "shell") else None
            if path[3] not in hooks or (command is not None and hooks[path[3]][1] is None):
                hooks[path[3]] = (hooks.get(path[3], (number, None))[0], command)
    if hatch is not None:
        found.runs.append(Runs("project.build-backend", "medium", _HATCH_SAID, file, hatch))
    for name, (number, command) in hooks.items():
        said = _shown(command) if command is not None else "a call or a list this check does not read"
        found.runs.append(Runs(
            "project.install-script", "medium",
            f"pdm runs the script \"{name}\" by itself at pdm install: {said}", file, number, command))


_HATCH_SAID = ("hatchling runs the folder's custom build hook (hatch_build.py, or the path given) when the folder is "
               "installed or built (pip install ., python -m build). This check does not read it")


def _hatch_custom_hook(path: tuple[str, ...], start: int = 2) -> bool:
    """Whether a table or a key belongs to a custom hook of hatchling (hatch.pypa.io/latest/plugins/build-hook/
    custom/ and .../metadata-hook/custom/): [tool.hatch.build.hooks.custom], [tool.hatch.build.targets.wheel.hooks.
    custom] and [tool.hatch.metadata.hooks.custom] in pyproject.toml; the same without "tool.hatch" in hatch.toml
    (`start` 0)."""
    return ((start == 0 or path[:2] == ("tool", "hatch")) and path[start:start + 1] != ("envs",)
            and any(path[at:at + 2] == ("hooks", "custom") for at in range(start, len(path) - 1)))


def _hatch_toml(found: Found, file: str, lines: list[str]) -> None:
    tables: list[tuple[int, tuple[str, ...]]] = []
    keys = [(number, path) for number, _, path, _ in repo_scan.toml_keys(lines, tables)]
    hook = min((number for number, path in tables + keys if _hatch_custom_hook(path, 0)), default=None)
    if hook is not None:
        found.runs.append(Runs("project.build-backend", "medium", _HATCH_SAID, file, hook))


def _composer_json(found: Found, file: str, text: str) -> None:
    try:
        document = jsonutil.loads(text)
    except (ValueError, RecursionError):
        found.skip(file, "not JSON this check reads, so its scripts were not checked")
        return
    if not isinstance(document, dict):
        return
    config = document.get("config")
    if isinstance(config, dict) and config.get("allow-plugins") is True:
        found.runs.append(Runs(
            "project.tool-setting", "medium",
            "\"allow-plugins\" is true, so every Composer plugin among the packages this folder asks for runs its "
            "code at composer install and update, without the question Composer asks otherwise",
            file, _line_of(text, '"allow-plugins"')))
    scripts = document.get("scripts")
    if scripts is None:
        return
    if not isinstance(scripts, dict):
        found.skip(file, "its \"scripts\" is not an object, so it was not checked")
        return
    count = 0
    for name in COMPOSER_SCRIPTS:
        listed = scripts.get(name)
        if listed is None:
            continue
        entries = listed if isinstance(listed, list) else [listed]
        if not all(isinstance(entry, str) for entry in entries):
            found.skip(file, f"its script \"{name}\" is not text or a list of texts, so it was not checked")
            continue
        for entry in entries:
            if not entry.strip():
                continue
            count += 1
            if count > MAX_PER_FILE:
                continue
            # A PHP method Composer calls, or a line that starts with "@" (another script, @php, @composer), is
            # no command line for the command reader.
            command = None if entry.lstrip().startswith("@") or _PHP_CALLBACK.fullmatch(entry.strip()) else entry
            found.runs.append(Runs(
                "project.install-script", "medium",
                f"Composer runs the script \"{name}\" by itself at composer install, update or create-project: "
                f"{_shown(entry)}", file, _line_of(text, f'"{name}"'), command))
    if count > MAX_PER_FILE:
        found.runs.append(Runs("project.install-script", "medium",
                               f"{count - MAX_PER_FILE} more such script line(s) in this file, not named here", file))


def _cargo_toml(found: Found, file: str, lines: list[str], beside: frozenset[str], folder: str) -> None:
    """A package's Cargo.toml: its build script (the `build` it names, or the build.rs beside it) and whether it
    is a procedural macro. Both are programs cargo runs while it builds, and rust-analyzer when an editor opens
    the folder (rust-analyzer.github.io: cargo.buildScripts.enable and procMacro.enable, on by default)."""
    script: str | None = CARGO_BUILD_SCRIPT if CARGO_BUILD_SCRIPT in beside else None
    line: int | None = None
    macro: int | None = None
    for number, _, path, value in repo_scan.toml_keys(lines):
        if path == ("package", "build"):
            named = _toml_text(value)
            script, line = (named, number) if named is not None else (None, None) if value.strip() == "false" \
                else (script, line)
        elif path in (("lib", "proc-macro"), ("lib", "proc_macro")) and value.strip() == "true":
            macro = number
    if script is not None:
        where = f"{folder}/{script}" if folder else script
        named_here = line is not None
        found.runs.append(Runs(
            "project.build-program", "low",
            "cargo compiles and runs this build script at cargo build, check, test and run, and rust-analyzer "
            "does when an editor opens the folder. This check does not read it"
            + (f" ({_shown(script, 80)}, named by \"build\")" if named_here else ""),
            file if named_here else where, line))
    if macro is not None:
        found.runs.append(Runs(
            "project.build-program", "low",
            "this package is a procedural macro: the compiler runs its code while it builds whatever uses it, "
            "and rust-analyzer does while an editor shows such code. This check does not read it", file, macro))


def _cargo_config(found: Found, file: str, lines: list[str]) -> None:
    count = 0
    for number, _, path, value in repo_scan.toml_keys(lines):
        said = next((said for wanted, said in CARGO_SETTINGS if repo_scan.toml_matches(path, wanted)), None)
        if said is None or value.startswith("{"):
            continue
        count += 1
        if count <= MAX_PER_FILE:
            # Medium for a program named by a path, which may be the folder's own; low for a name looked up on
            # the PATH (linker = "clang"), which many projects set.
            named = "".join(_toml_strings(value)[:1])
            level = "medium" if path[0] == "source" or "/" in named or "\\" in named or named.startswith(".") \
                else "low"
            found.runs.append(Runs("project.tool-setting", level,
                                   f"{'.'.join(path)} = {_shown(value, 120)}: {said}. Cargo reads this file for "
                                   "every command typed in the folder; it is matched line by line, not parsed",
                                   file, number))
    if count > MAX_PER_FILE:
        found.runs.append(Runs("project.tool-setting", "medium",
                               f"{count - MAX_PER_FILE} more such key(s) in this file, not named here", file))


def _wrapper(found: Found, file: str, lines: list[str], tool: str, hosts: frozenset[str]) -> None:
    """A Gradle or Maven wrapper's properties: where the wrapper script downloads the tool it then runs from."""
    for number, line in enumerate(lines, 1):
        entry = _PROPERTY.match(line)
        if entry is None or line.lstrip().startswith(("#", "!")) or entry.group(1) not in WRAPPER_KEYS:
            continue
        value = entry.group(2).replace("\\", "")  # a properties file writes "https\://"
        address = _ADDRESS.match(value)
        if address is None:
            continue
        scheme, host = address.group(1).lower(), address.group(2).lower()
        if scheme == "http":
            found.runs.append(Runs(
                "project.tool-setting", "medium",
                f"the wrapper downloads the {tool} it runs over a connection without encryption "
                f"({entry.group(1)}): {_shown(value)}", file, number))
        elif scheme != "https" or host not in hosts:
            found.runs.append(Runs(
                "project.tool-setting", "low",
                f"the wrapper downloads the {tool} it runs from {_shown(host or scheme, 80)}, not from "
                f"{tool}'s own host ({entry.group(1)}): {_shown(value)}", file, number))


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


def _is(file: str, tail: str) -> bool:
    """Whether a path of the folder is `tail` or ends with it as whole names."""
    return file == tail or file.endswith("/" + tail)


def _no_scripts(found: Found, file: str, text: str) -> None:
    """The reader of a file that names no program to run."""


def _lookalike_dependencies(found: Found, file: str, lowered: str, text: str) -> None:
    """ "project.lookalike-dependency": each dependency a file names one slip away from another package
    (dependency_names.py)."""
    for dependency, other, popular, beside in dependency_names.lookalikes(dependency_names.read(lowered, text)):
        registry = "npm" if dependency.ecosystem == dependency_names.NPM else "PyPI"
        what = (f"{_shown(other, 100)!r}, a well-known package" + (", which this file names too" if beside else "")
                if popular else
                f"{_shown(other, 100)!r}, which this file asks for at the same version")
        found.runs.append(Runs(
            "project.lookalike-dependency", "medium" if popular or beside else "low",
            f"the dependency {_shown(dependency.name, 100)!r} ({registry}) is named one letter away from {what}. A "
            "package published under a mistyped name is installed, and its code run, by whoever installs this "
            "folder's packages. Check that it is the package you mean", file, dependency.line))


def _check_file(found: Found, path: str, file: str, name: str, beside: frozenset[str] = frozenset(),
                gradle_above: bool = False) -> None:
    lowered = name.lower()
    by_lines = None  # a reader that takes the file's lines
    if name == PACKAGE_FILE:
        reader = _package_json
    elif name == COMPOSER_FILE:
        if "vendor" in file.split("/")[:-1]:
            return  # a package Composer installed: it runs the scripts of the root package only
        reader = _composer_json
    elif name == SUBMODULES_FILE:
        reader = _submodules
    elif lowered in MAKEFILES or lowered in PRE_COMMIT_FILES:
        reader = None
    elif name == PYPROJECT_FILE:
        reader, by_lines = None, _pyproject
    elif name == HATCH_FILE:
        reader, by_lines = None, _hatch_toml
    elif name == CARGO_FILE:
        folder = file[:-len(name)].rstrip("/")
        if CARGO_BUILD_SCRIPT in beside:
            _note(found, os.path.join(os.path.dirname(path), CARGO_BUILD_SCRIPT),
                  f"{folder}/{CARGO_BUILD_SCRIPT}" if folder else CARGO_BUILD_SCRIPT)
        reader, by_lines = None, lambda found, file, lines: _cargo_toml(found, file, lines, beside, folder)
    elif any(_is(file, config) for config in CARGO_CONFIG_FILES):
        reader, by_lines = None, _cargo_config
    elif _is(file, GRADLE_WRAPPER):
        reader, by_lines = None, lambda found, file, lines: _wrapper(found, file, lines, "Gradle", GRADLE_HOSTS)
    elif _is(file, MAVEN_WRAPPER):
        reader, by_lines = None, lambda found, file, lines: _wrapper(found, file, lines, "Maven", MAVEN_HOSTS)
    elif _is(file, MAVEN_EXTENSIONS):
        _note(found, path, file)
        found.runs.append(Runs("project.tool-setting", "low",
                               "Maven fetches the extensions this file names and loads them into every mvn command "
                               "run in the folder. This check does not read it", file))
        return
    elif name in GRADLE_SETTINGS or (name in GRADLE_BUILDS and not gradle_above
                                     and not beside.intersection(GRADLE_SETTINGS)):
        _note(found, path, file)
        found.runs.append(Runs("project.build-program", "low",
                               "Gradle runs this file, and the build scripts of the projects it takes in, as "
                               "programs at every gradle command, and an editor does when it imports the folder. "
                               "This check does not read it", file))
        return
    elif name in PROGRAM_FILES:
        _note(found, path, file)
        found.runs.append(Runs("project.build-program", "low",
                               f"this file is a program: {PROGRAM_FILES[name]}. This check does not read it", file))
        return
    elif name in PNPM_FILES:
        _note(found, path, file)
        found.runs.append(Runs("project.build-program", "low",
                               "pnpm loads this file as JavaScript at every pnpm install, and its hooks change which "
                               "packages are installed and from where. It is matched for a few patterns, not read as "
                               "a program", file, program=file))
        return
    elif name == SETUP_FILE:
        _note(found, path, file)
        found.runs.append(Runs("project.setup-script", "low",
                               "pip runs this file as a program when the folder is installed or built (pip install "
                               "., python -m build). It is matched for a few patterns, not read as a program", file,
                               program=file))
        return
    elif dependency_names.REQUIREMENTS_FILE.fullmatch(lowered):
        reader = _no_scripts  # a list of packages: read for their names alone, below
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
    _lookalike_dependencies(found, file, lowered, text)
    if reader is not None:
        reader(found, file, text)
    elif by_lines is not None:
        by_lines(found, file, _lines(found, file, text))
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
    waiting = [(folder, "", 0, False)]  # the last: whether a folder above holds a settings.gradle
    folders = 0
    while waiting:
        path, relative, depth, gradle_above = waiting.pop()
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
        beside = frozenset(entry.name for entry in listed)
        gradle_here = gradle_above or bool(beside.intersection(GRADLE_SETTINGS))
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
                _check_file(found, entry.path, file, entry.name, beside, gradle_above)
            elif entry.name == HUSKY_FOLDER:
                _husky(found, entry.path, file)
            elif entry.name.lower() not in NOT_ENTERED:
                if depth >= MAX_DEPTH:
                    found.skip(file, f"more than {MAX_DEPTH} folders deep, so it was not entered")
                else:
                    waiting.append((entry.path, file, depth + 1, gradle_here))
    found.runs.sort(key=lambda runs: (runs.file, runs.line or 0))
    return found
