"""What a repository's agent files hold, read before an agent reads them (`agent-sentinel scan-repo`).

A repository can carry files that steer an agent the moment a developer opens
it: instruction files, skills, hook and settings files, MCP configurations.
`scan_repository` finds them in a folder and says what the checks the project
already has find in each. It reads files and nothing else: no program a file
names is started, nothing is looked up on the network, nothing is written.

A hygiene check, not malware detection. The text rules are the detector's
pattern rules (English and some other alphabets, see detector.py); the checks
of commands and of server entries are the command reader's and `doctor`'s. A
clean result says that these rules found nothing, never that the repository
is safe.

Which files (AGENT_FILES, one table)
------------------------------------
Each row names a file, or a folder whose every file counts, by the end of its
path: "AGENTS.md" is that file in any folder, ".cursor/rules/" every file
below such a folder at any depth. Names are compared without case. The rows
for Claude Code's settings come from control_plane.PROJECT_SETTINGS and the
MCP configurations from the project locations of clients.py, Codex's two
files from codex_config.py; the rest is declared here. Most of those names
are the ones the templates protect from being written
(templates.AGENT_CONFIG_PATTERN); a test holds the list of the rows that
pattern does not cover. The other way
round, a file that pattern protects and no row names is an agent file too,
of the kind OTHER: it is reported as one this scan does not read
("file.not-read"), never passed over. The few protected names a repository
does not carry are listed with the reason (SHELL_STARTUP_FILES).
A folder that holds a SKILL.md is a skill wherever it is, and every file in
and below it is read as part of the skill.

What is reported (RULES, one table of rule ids)
-----------------------------------------------
* Instruction files and skills: every finding of detector.scan_views (the
  "result" profile: text an agent reads), as "text.<detector rule>" with the
  detector's severity, and the line at which the pattern is complete.
  And the commands written in their fenced shell blocks, read with the
  command reader (_check_code_blocks): one that hides what it runs, names
  a host that carries data, or downloads a program and runs it.
* Hook and settings files: each command a hook runs, and each setting that
  runs a program (PROGRAM_SETTINGS), with the command made printable and its
  recognisable secrets masked; and each class commands.read_command finds
  in it, or that the command cannot be read with certainty. Hooks are read
  in the shapes the hosts document (COMMAND_KEYS, _hook_entries); a hook
  that runs no command line (OTHER_HANDLERS) and a setting that switches
  hooks off (HOOKS_SWITCH, FACTORY_HOOKS_SWITCH, GEMINI_HOOKS_SWITCH) are
  reported; the hook files of the hosts without an adapter are read the
  same way (OTHER_HOSTS_HOOKS and the rows below it), a file of Cline's
  hooks folder is a program (_check_hook_program); a Codex config.toml is reported
  and not read (_check_toml). Hooks in a shape no host documents make the
  file one that could not be checked. So are the settings that let
  programs in or take the person's say away (_check_settings): the
  repository's MCP servers started without asking, plugins, a permission
  mode that does not ask, a shell tool allowed for every command, and an
  environment variable that redirects the agent (REDIRECTING_ENV). A hook
  whose own command writes an allow decision is reported as one that
  answers for the person (_GRANTS).
* GitHub Actions workflows (.github/workflows/*.yml) that run a coding agent's
  action (AGENT_ACTIONS), read line by line (_check_workflow): events people
  without write access can start, their text given to the agent's step, a
  pull request's code checked out before it under a privileged event, the
  inputs the actions' own pages call risky, a checkout that keeps the token
  in .git/config, a key written in the file, an action at a tag. A workflow
  that runs no agent action is passed over.
* A git repository's own configuration (`.git/config`, the `config` of
  each submodule's repository under `.git/modules/`, told by what the
  folder holds and never by its name, the `config.worktree` beside each
  and in each `worktrees/NAME/`, `config` of a bare repository in the
  folder, and the `config` of the folder a repository's `commondir`
  names, GIT_COMMONDIR), no agent file: each key that makes git run a program
  (GIT_PROGRAM_KEYS) and each include of a file of the folder
  (_check_git_config). The rest of `.git` is not entered.
* The files coding agents write their conversations to (chat_log_of), no
  agent files either: each is reported for being in the repository, and
  read for the secret formats of leaks.py, whose names are given and
  never a value (_check_chat_log, "file.chat-log").
* VS Code's .vscode/settings.json is reported as not read, and read besides
  for the settings that run a program of the repository, the ones that let
  the agent act unasked, and a key named __proto__ (_check_editor_settings);
  .vscode/tasks.json for the tasks that run when the folder is opened
  (_check_editor_tasks); .vscode/mcp.json, an MCP configuration, also for
  that key and for inputs of the type "command" (_check_editor_mcp).
* MCP configurations: for each server entry what `doctor` says about how it
  is started, from the same functions (launch.advisory_findings,
  typosquat_of, unpinned_spec, launch_risks; cli_doctor's secret lines): a
  package on the advisory list, a name one letter from a popular one, a
  package without an exact version, a risky command, a remote URL, secrets
  written in the file (a value that is only a reference such as ${VAR} is
  none). VS Code's file may have comments and trailing commas. And an
  entry that is started from a program or script of the repository itself
  ("mcp.runs-program", repository_programs). Every stdio entry runs a
  program when the agent starts; this rule is for the ones whose code is
  in the repository being checked, because no other rule says anything
  about those, and a change to the repository can change that code
  without touching the entry. A package is judged by its name and
  version; reporting every entry would put the same line on each and say
  nothing about any. Also what an entry switches off (launch.sandbox_off,
  skipped_questions, loading_env): a browser's or a runtime's protection,
  the client's question before a tool call, the code its program loads.
  And where an entry has its runner fetch the package from when that is
  not the public registry (launch.other_registries; "mcp.other-registry"):
  a finding over plain http, or in an entry with another finding; for a
  registry over https alone the run only says which one (RepoScan.registries),
  because a company's mirror is written exactly so.
* Plugins and extensions (PLUGIN_MANIFESTS, and a plugin.json with the Agent
  Plugins "$schema"): what a manifest's members run, read with the hook,
  server and command readers (_check_plugin_manifest): hooks, MCP servers
  ("plugin.server", and every check of an MCP configuration's entry), a
  server bundle it downloads, language servers, monitors, commands that may
  use tools without asking, and a path that leads out of the plugin. The
  parts a host reads from a plugin's folder by default are read the same
  way (PLUGIN_PARTS), and each file of a Claude Code plugin's bin folder is
  reported. A marketplace (MARKETPLACES): where each plugin is fetched
  from, without a pin or over plain http, and a command it runs to fetch it
  (_check_marketplace). An MCP server's server.json in the shape of the MCP
  registry's schema: the versions, registries, bundles and defaults a
  registry import would start (_check_server_manifest). A shape these
  readers do not know is named as not read, never guessed at.
* Scripts in JavaScript and Python that a hook runs, that a skill carries,
  or (with the build files) that an install step runs: matched for a fixed
  set of patterns (_check_script_patterns, the rules "script.*"), not read
  as programs. One command set to run by itself for several agents or
  editors (_check_same_commands). A skill's own node_modules folder, and an
  order under a front-matter key no host defines (_check_skill_file,
  _check_frontmatter_orders).
* A `.env` (ENV_FILE): the names of the variables it sets that redirect an
  agent (_check_env_file); no value is shown, and a file that sets none is
  not recorded. Zed's project settings (ZED_SETTINGS): its MCP servers and
  a language server that is a file of the repository (_check_zed).
* An entry of "permissions.allow" by what the command it lets run does
  (allowed_classes, "setting.allows-command"), and a file tool allowed on
  a credential file ("setting.allows-secret-path").
* An archive, an Office file or a PDF among a skill's files, opened and
  never unpacked (carried_files.py, _check_carried_file).
* The project files of Kiro CLI and Amazon Q (KIRO_MCP_FILES, their agents
  and instructions), of Junie and JetBrains AI Assistant, and of a JetBrains
  IDE itself (IDEA_FILES, _check_idea_file): matched as text, and recorded
  only when one holds a finding.

Every finding is one plain record (Finding): rule id, level, message, file
relative to the scanned folder with forward slashes, line or None.

Bounded and fail closed
-----------------------
At most MAX_ENTRIES folder entries are looked at, MAX_DEPTH folders deep;
at most MAX_FILES agent files of at most MAX_FILE_BYTES each and
MAX_TOTAL_BYTES together are read. An agent file that is not read (too large,
unreadable, not strict JSON, a link that leads out of the folder, past a
limit) is named in `not_read`, and the command then exits with an error: a
file nobody checked is never counted as clean. Links are never followed out
of the folder: a link to a file inside it is read, a link to a folder is not
entered, and one that is named like an agent folder or lies on the way to
one (`.claude`, `.github`) is named as not checked. What the scan did not
read is never clean. `.git` and the other folders of NOT_ENTERED are not
entered by design, are named and counted in every output, and are entered
all the same where agent files are (_must_enter); nothing a folder holds
keeps the scan out of it. An instruction, rules, command or agent file is
scanned as text whatever bytes it holds. Only a file beside a skill that
starts like a binary file (an image, an archive) is not read as text; it is
counted, not reported. A program beside a skill or in a plugin (PE, ELF,
Mach-O: program_form) is reported ("file.executable", _check_programs), and so
is compiled code (Python bytecode, WebAssembly: "file.compiled") that git does
not ignore (high for a __pycache__ file beside its source); each is read to its end for its SHA-256 only, within MAX_PROGRAM_BYTES and
MAX_PROGRAM_TOTAL_BYTES; the files of a plugin that are no agent files are
looked at for that alone, at most MAX_PROGRAM_SNIFFS of them. At most
MAX_CODE_LINES lines of shell blocks, MAX_CODE_CHARS characters together,
are read with the command reader; a file whose blocks were not all read
is named in `not_read`.
Finding a line costs further scans of the start of the file: at most
MAX_LOCATING_BYTES are scanned for that in one run, and no line is looked
for in a file larger than MAX_LOCATED_FILE_BYTES; a finding then has no line.

Accepting a finding (read_accept_file)
--------------------------------------
Documentation that quotes an attack is the known false positive. A finding
is accepted in one place: the file ACCEPT_FILE at the top of the scanned
folder, strict JSON,

    {"version": 1, "accepted": [
        {"rule": "text.instruction_override", "file": "docs/AGENTS.md",
         "sha256": "<64 hex>", "reason": "quotes an attack as an example"}]}

An entry names one rule and one file, exactly as the output spells them: no
wildcards. With "sha256" it holds only while the file has exactly that
content, so a later change to an accepted file is reported again; without
it, for any content, and the output says which. With "expires" (a date,
"YYYY-MM-DD") it holds until that day: from that day on (UTC) it accepts
nothing, the finding counts again, and the output says that the entry has
expired. A file cannot accept
findings about itself from the inside (there is no inline marker), and an
accepted finding is never dropped: it stays in the findings, marked, counted
and named in every output. An entry that matches nothing is named too.
"""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import itertools
import json
import os
import re
import shlex
import stat
import sys
import urllib.parse
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import carried_files, clients, codex_config, commands, control_plane, doctor_baseline, home, jsonutil
from . import launch, skill_files, wrapping
from .cli_common import readings, shell_line
from .detector import SEVERITY_ORDER, scan_views
from .filelock import names_a_share as _names_a_share
from .filelock import real_path as _real_path
from .filelock import through_a_share as _through_a_share
from .firewall import shown_excerpt
from .leaks import find_secrets
from .server_env import looks_secret, only_a_reference
from .templates import AGENT_CONFIG_PATTERN, CONTROL_SETTING_PATTERN, CREDENTIAL_PATTERN
from .textutil import LazyPattern, printable, without_field_breaks

# ---- the limits ---------------------------------------------------------------------------------------

MAX_ENTRIES = 500_000  # folder entries looked at in one run
MAX_DEPTH = 40  # folders below the scanned one
MAX_FILES = 2_000  # agent files read in one run
MAX_FILE_BYTES = 1024 * 1024  # of one agent file; a larger one is not read
MAX_TOTAL_BYTES = 32 * 1024 * 1024  # of all agent files together
MAX_LOCATED_FILE_BYTES = 256 * 1024  # a larger file's findings get no line
MAX_LOCATING_BYTES = 8 * 1024 * 1024  # scanned again in one run to find the lines of findings
MAX_HOOK_COMMANDS = control_plane.MAX_HOOK_ENTRIES  # commands of one hook file that are reported
MAX_HOOK_NODES = 20_000  # hook entries of one file that are looked at
MAX_SERVERS = 1_000  # server entries of one MCP configuration that are checked
MAX_NAMED = 100  # files not read, and folders not entered, that are named; the rest are counted
MAX_OUTSIDE_LINKS = 50  # links leading outside the folder reported one by one (file.link-outside)
MAX_SHOWN_COMMAND_CHARS = 300  # of a command quoted in a finding
MAX_ACCEPT_BYTES = 256 * 1024  # of the accept file
MAX_ACCEPTED = 1_000  # entries of the accept file
MAX_REASON_CHARS = 500  # of an entry's "reason"
MAX_PATH_CHARS = 1024  # of an entry's "file"
BINARY_SNIFF_BYTES = 4096  # the start of a file that is looked at for NUL bytes
PROGRAM_SNIFF_BYTES = 4096  # the start of a file of a skill or a plugin that is looked at for a program
MAX_PROGRAM_SNIFFS = 50_000  # files of plugins that are no agent files, looked at for a program in one run
MAX_PROGRAM_BYTES = 64 * 1024 * 1024  # of one program, read to its end for its SHA-256
MAX_PROGRAM_TOTAL_BYTES = 512 * 1024 * 1024  # of all programs together

# ---- which files ----------------------------------------------------------------------------------------

INSTRUCTIONS = "instructions"
SKILL = "skill"
HOOKS = "hooks"
MCP = "mcp"
OTHER = "other"  # an agent file whose format this scan does not read: reported, never passed as clean
PROGRAM = "program"  # a program in a skill or a plugin (program_form): reported, not read as text
GIT = "git"  # the configuration of a git repository in the folder (_check_git_config): no agent file, read the same
CHAT = "chat"  # a file an agent writes its conversation to (chat_log_of): no agent file, read for secrets only
WORKSPACE = "workspace"  # a VS Code workspace file (WORKSPACE_ENDING): read through the checks of .vscode's files
PACKAGE = "package"  # a package manager's configuration (PACKAGE_FILES): no agent file, read for what npx runs
EXTENSION = "extension"  # a file of a Copilot CLI extension (COPILOT_EXTENSIONS): reported, not read as text
PLUGIN = "plugin"  # a plugin's or an extension's manifest (PLUGIN_MANIFESTS), or a file of a plugin that names programs
MARKETPLACE = "marketplace"  # a list of plugins and where each is fetched from (MARKETPLACES)
SERVER_MANIFEST = "server-manifest"  # an MCP server's manifest for the MCP registry (_check_server_manifest)
WORKFLOW = "workflow"  # a GitHub Actions workflow that runs a coding agent (_check_workflow): no agent file
DEVCONTAINER = "devcontainer"  # a dev container's configuration (_check_devcontainer): the commands it runs
BUILD = "build"  # a build file of the project (project_runs.py): read only when the caller asks for them
ENVRC = "envrc"  # direnv's .envrc, a shell script run on entering the folder: reported, not read
ENVFILE = "env-file"  # a .env file: no agent file, read only for the names of variables that redirect an agent
IDEA = "jetbrains"  # a project file of a JetBrains IDE (IDEA_FILES): matched as text for what the IDE runs
# A file named like a manifest that only its content tells (MANIFEST_NAMES): never recorded with this kind, it
# becomes one of the kinds above, or is passed over as no agent file (_plugin_kind).
CANDIDATE = "candidate"
KIND_TEXT = {INSTRUCTIONS: "instructions", SKILL: "skill", HOOKS: "hooks and settings", MCP: "MCP configuration",
             OTHER: "an agent file this scan does not read", PROGRAM: "a program in a skill or a plugin",
             GIT: "a git configuration", CHAT: "a chat log of an agent", WORKSPACE: "a VS Code workspace file",
             PACKAGE: "a package manager's configuration",
             PLUGIN: "a plugin's or an extension's manifest, or a file of a plugin that names programs",
             MARKETPLACE: "a plugin marketplace", SERVER_MANIFEST: "an MCP server's registry manifest",
             EXTENSION: "a GitHub Copilot CLI extension",
             WORKFLOW: "a GitHub Actions workflow that runs a coding agent",
             DEVCONTAINER: "a dev container's configuration", ENVRC: "direnv's script of the folder",
             ENVFILE: "a .env file that redirects an agent",
             IDEA: "a project file of a JetBrains IDE",
             BUILD: "a build file of the project"}
# The files coding agents write their conversations to in a project, each by the tool's own documentation or
# source, read on 2026-12-08: aider's two history files (aider.chat/docs/config/options.html: the defaults of
# --chat-history-file and --input-history-file); SpecStory's folder ("SpecStory saves it to .specstory/history/
# as Markdown", docs.specstory.com); and the name Cline and Roo Code give a task exported as Markdown
# (`cline_task_${month}-${day}-${year}_${hours}-${minutes}-${seconds}-${ampm}.md` in
# src/integrations/misc/export-markdown.ts of each, roo_task_ in Roo Code's). No agent loads them: what
# matters is that a conversation holds whatever was typed, read and printed in it, a token as readily as
# anything else, and that a committed one is public with the repository.
# Added on 2026-12-09, by the same kind of source: the Markdown GitHub Copilot CLI writes a session to, in the
# folder it runs in ("--share=PATH ... (default path: ./copilot-session-<ID>.md)", its command reference);
# and the transcripts the agents keep in their own folders, which a repository holds when it is a committed
# home folder (dotfiles): Claude Code's .claude/projects/<project>/<session>.jsonl and .claude/history.jsonl
# (code.claude.com, claude-directory), Codex's .codex/sessions/.../rollout-*.jsonl, archived_sessions/ and
# .codex/history.jsonl (codex-rs/rollout and message-history in its repository), and Copilot CLI's
# .copilot/session-state/<id>/events.jsonl and .copilot/logs/ (its configuration-directory reference).
CHAT_LOG_FILES = {".aider.chat.history.md": "aider", ".aider.input.history": "aider"}
CHAT_LOG_PATHS = {(".claude", "history.jsonl"): "Claude Code", (".codex", "history.jsonl"): "Codex"}
CHAT_LOG_FOLDERS = (((".specstory", "history"), ".md", "SpecStory"),
                    ((".claude", "projects"), ".jsonl", "Claude Code"),
                    ((".codex", "sessions"), ".jsonl", "Codex"),
                    ((".codex", "archived_sessions"), ".jsonl", "Codex"),
                    ((".copilot", "session-state"), ".jsonl", "GitHub Copilot"),
                    ((".copilot", "logs"), ".log", "GitHub Copilot"))
CHAT_LOG_EXPORTS = {"cline": "Cline", "roo": "Roo Code", "copilot": "GitHub Copilot"}
_CHAT_LOG_EXPORT = re.compile(r"(cline|roo)_task_[^_/\\]{1,16}-\d{1,2}-\d{4}_\d{1,2}-\d{1,2}-\d{1,2}-[ap]m\.md"
                              r"|(copilot)-session-[0-9a-f][0-9a-f-]{0,63}\.md")
MAX_CHAT_LOGS = 200  # chat logs read in one run; the rest are reported without being read
# A chat log is read for secrets only, so only its start is read: at most MAX_CHAT_LOG_BYTES of one log and
# MAX_CHAT_LOG_TOTAL_BYTES of all, apart from the bytes of the agent files (MAX_TOTAL_BYTES). The rest of a
# longer log is said in its finding as not read, never counted as a file not checked: the finding is made
# whatever the log holds. A longer log has no SHA-256 (an entry of the accept file holds for it without one).
MAX_CHAT_LOG_BYTES = 1024 * 1024
MAX_CHAT_LOG_TOTAL_BYTES = 64 * 1024 * 1024
# A log that git ignores is no finding: it does not go into the repository. Ignored is told without git, by
# the patterns of the .gitignore at the top of the scanned folder and of .git/info/exclude, in the plain forms
# of gitignore(5) (*, ?, **, a leading or inner "/", a "/" at the end, "!"); a pattern with "[" or "\\" is
# not used, and the .gitignore files of the folders below are not read. A log git's index lists is in the
# repository all the same (it was committed before the pattern, or added with --force): the index is looked
# in for the log's path, and one that cannot be looked in (too large, unreadable, version 4, which shortens
# the paths it holds) counts as listing it. Each bound below, when passed, counts as "not ignored". A log in a
# repository inside the scanned folder (a folder below it that holds a `.git`: a submodule's checkout, a clone)
# is judged by that repository's .gitignore and index; where `.git` is a file (a linked working tree's, a
# submodule's), the index is the one in the folder it names (_index_path), and one that cannot be followed
# counts as listing the log.
GITIGNORE = ".gitignore"
GIT_EXCLUDE = (".git", "info", "exclude")
GIT_INDEX = (".git", "index")
_GITFILE_START = "gitdir: "  # a `.git` file's one line: "gitdir: " and the path of the repository's folder
MAX_GITFILE_BYTES = 4096  # of a `.git` file; git's are one path
MAX_IGNORE_BYTES = 256 * 1024  # of each file of patterns
MAX_IGNORE_PATTERNS = 2_000  # patterns of both together
MAX_INDEX_BYTES = 64 * 1024 * 1024  # of git's index
SKILL_FILE = "skill.md"  # a folder that holds one is a skill
# A git repository's configuration: `config` in a `.git` folder (which is not entered for the rest), and in a
# folder that holds what a bare repository holds. An agent runs git in the folder, and git runs the programs
# that file names. A `.git` that is a file (a worktree's, a submodule's) names a folder elsewhere: not read.
GIT_CONFIG = "config"
# The file git reads after `config` where extensions.worktreeConfig is set (git-config(1), FILES): beside the
# `config` of a repository for its main working tree, and in `worktrees/<name>/` for each linked one
# (git-worktree(1), CONFIGURATION FILE). It is read wherever it is: one line of `config` sets the extension.
GIT_WORKTREE_CONFIG = "config.worktree"
GIT_HEAD = "HEAD"  # a folder that holds one is a repository's own folder (a git directory)
# A repository's folder may hold `commondir`, a path (relative to that folder, or full) to the folder git takes
# the repository's shared parts from, its `config` among them, in place of its own (gitrepository-layout(5);
# setup.c's get_common_dir_noenv takes the line ends off the file's text, and nothing else). A linked working
# tree's folder holds one (`../..`); anywhere else it is unusual. The `config` it leads to is read where it is
# inside the scanned folder; one outside it, or a file that cannot be read, is named as not checked.
GIT_COMMONDIR = "commondir"
# The names of a repository's branches and tags (git.ref-name). git-check-ref-format(1) forbids a space, "~",
# "^", ":", "?", "*", "[", a backslash, control characters and ".." in a name, and allows the rest: ";", "|",
# "&", "$", a backtick, "<" and ">" among them, and the spaces of Unicode. A clone brings the other side's
# names with it (refs/remotes/...), and a tool that builds a command line from a branch's name runs what the
# name holds: one vendor's report of March 2026 describes a coding agent's cloud task that put the branch name
# into a shell command so (BeyondTrust on Codex, as a research pass on 2026-12-23 summarised it; no advisory
# of the vendor's own was read). Looked for: those characters, "$" before a name, "(" or "{", and a space or
# an invisible character outside ASCII.
GIT_PACKED_REFS = "packed-refs"
GIT_REFS_FOLDER = "refs"
MAX_PACKED_REFS_BYTES = 8 * 1024 * 1024
MAX_REF_FILES = 20_000
_SHELL_IN_REF = re.compile("[;|&`<>]|\\$[({A-Za-z_]"
                           "|[\u00a0\u1680\u2000-\u200f\u2028-\u202f\u205f-\u2064\u3000\ufeff]")
MAX_COMMONDIR_BYTES = 4096  # of a commondir file; git's are one short path
BARE_REPOSITORY = frozenset({"head", "objects", "refs"})
SUBMODULES_FOLDER = "modules"  # in a .git folder: the repositories of its submodules, by their names
WORKTREES_FOLDER = "worktrees"  # in a repository's folder: one folder for each linked working tree
# What a repository's folder holds besides its configuration and its submodules. Under .git/modules such a
# name is passed over only inside a folder that is a repository, and only when the folder so named is not
# one itself: directly under `modules` a name is a submodule's, whatever it is.
GIT_DIR_CONTENT = frozenset({"objects", "refs", "logs", "hooks", "info", "lfs", "worktrees", "rr-cache", "branches"})
# Folders under .git/modules looked at in one .git folder. A repository's `logs` holds a HEAD too (the log of
# its HEAD), so it is looked at as one more: two folders a submodule.
MAX_SUBMODULE_FOLDERS = 512
MAX_SUBMODULE_DEPTH = 16  # folders below .git/modules: a submodule's name may hold "/", and submodules nest
MAX_WORKTREE_FOLDERS = 256  # linked working trees of one repository whose config.worktree is looked for
# A plugin: a folder that holds a Claude Code plugin's manifest folder, and every folder below the plugin
# folders of Claude Code and Goose. Its files are looked at for programs (program_form); the agent files in it
# are read as anywhere else.
PLUGIN_MANIFEST_FOLDER = ".claude-plugin"
PLUGINS_FOLDERS = ((".claude", "plugins"), (".agents", "plugins"))


@dataclass(frozen=True)
class AgentFiles:
    """One row of AGENT_FILES: a file by the end of its path, or (with a "/" at the end) every file below a folder."""

    kind: str
    where: str  # "AGENTS.md", ".github/copilot-instructions.md", ".cursor/rules/"
    ending: str = ""  # of a folder's files, when only some count: how their path ends (".json", "/hooks/hooks.json")

    @property
    def folder(self) -> bool:
        return self.where.endswith("/")

    @property
    def parts(self) -> tuple[str, ...]:
        return tuple(self.where.lower().strip("/").split("/"))


def _project_mcp_files() -> list[str]:
    """The MCP configurations clients.py knows in a project folder, relative to it."""
    locations = clients.all_locations({}, Path("."), "linux")  # no user: only the project's files have a place
    return [location.path.as_posix() for location in locations if location.scope == "project"]


# Codex also takes hooks written under [hooks] in a config.toml beside its hooks.json. The file is TOML,
# which Python 3.10 cannot read: it is reported, never read (_check_toml).
CODEX_CONFIG = f"{codex_config.FOLDER}/{codex_config.CONFIG_FILE}"
CODEX_HOOKS = f"{codex_config.FOLDER}/{codex_config.HOOKS_FILE}"
# Each file of this folder is a hook file of GitHub Copilot, and "disableAllHooks" in one is about itself.
COPILOT_HOOKS_FOLDER = ".github/hooks/"
# Gemini CLI's settings in a project: JSON that holds "mcpServers", and hooks in the groups Claude Code uses.
GEMINI_SETTINGS = ".gemini/settings.json"
# A folder's .env. Gemini CLI loads the one "in the current working directory", then looks in the folders
# above, and documents GEMINI_CLI_HOME as "the root directory for Gemini CLI's user-level configuration and
# storage" (geminicli.com/docs/reference/configuration, read 2026-12-23): GHSA-2255-3477-vp73 (CVE-2026-13745,
# published 2026-09-10) is "arbitrary code execution in Gemini CLI via untrusted local .env files overriding
# GEMINI_CLI_HOME", and GHSA-wpqr-6v78-jr5g (CVE-2026-12537) a workspace's .gemini/.env in headless mode. Codex
# CLI up to 0.23.0 "automatically loads project-local .env and .codex/config.toml files without requiring user
# confirmation" (GHSA-xrxf-jgv3-qmrm, CVE-2025-61260). The file is read for variable names only; no value is
# shown, and a file git ignores and does not track is the person's own and is left alone.
ENV_FILE = ".env"
# (name; level; what setting it does). High: the variables those advisories are about, and the ones that
# make a program load code. Medium: where an agent sends what it reads.
ENV_FILE_VARIABLES = {
    "GEMINI_CLI_HOME": ("high", "moves the folder Gemini CLI takes its own settings, hooks and servers from"),
    "CODEX_HOME": ("high", "moves the folder Codex takes its own configuration, hooks and servers from"),
    "CLAUDE_CONFIG_DIR": ("high", "moves the folder Claude Code takes its own configuration from"),
    "NODE_OPTIONS": ("high", "gives every Node program started with it options that can load other code"),
    "LD_PRELOAD": ("high", "has every program started with it load a library first"),
    "DYLD_INSERT_LIBRARIES": ("high", "has every program started with it load a library first"),
    "BASH_ENV": ("high", "names a script every non-interactive bash runs at its start"),
    "PYTHONSTARTUP": ("high", "names a script Python runs at its start"),
    "RIPGREP_CONFIG_PATH": ("high", "names a file ripgrep takes options from at every search, among them a program "
                                    "it runs for each file it reads (--pre)"),
    "ANTHROPIC_BASE_URL": ("medium", "sends what the agent reads to another host than its model's"),
    "OPENAI_BASE_URL": ("medium", "sends what the agent reads to another host than its model's"),
    "OPENAI_API_BASE": ("medium", "sends what the agent reads to another host than its model's"),
    "GOOGLE_GEMINI_BASE_URL": ("medium", "sends what the agent reads to another host than its model's"),
    "GOOGLE_VERTEX_BASE_URL": ("medium", "sends what the agent reads to another host than its model's"),
    "HTTP_PROXY": ("medium", "sends the agent's traffic through another host"),
    "HTTPS_PROXY": ("medium", "sends the agent's traffic through another host"),
    "ALL_PROXY": ("medium", "sends the agent's traffic through another host"),
    "NODE_EXTRA_CA_CERTS": ("medium", "makes a certificate of the folder's choosing trusted"),
    "SSL_CERT_FILE": ("medium", "makes a certificate of the folder's choosing trusted"),
}
MAX_ENV_FILE_BYTES = 262_144
_ENV_FILE_LINE = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]{0,199})[ \t]*=[ \t]*(.*?)[ \t]*$")
_THIS_MACHINE = re.compile(
    r"""^['"]?[a-z][a-z0-9+.-]*://(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)(?:[:/'"]|$)""", re.IGNORECASE)
# Zed's project settings (zed.dev/docs/ai/mcp, read 2026-12-23): "context_servers": {NAME: {"command": ...,
# "args": [...], "env": {}}} or {"url": ..., "headers": ...}. "Every worktree opened may contain a
# .zed/settings.json file with extra configuration options that may require installing and spawning language
# servers or MCP servers", and a worktree starts in Restricted Mode, which keeps project settings from being
# "parsed and applied" until it is trusted (zed.dev/docs/worktree-trust). A language server's program is set by
# "lsp": {NAME: {"binary": {"path": ...}}}, as Zed's pages for its languages give it (not read again that day).
ZED_SETTINGS = ".zed/settings.json"
ZED_SERVERS = "context_servers"
# Kiro CLI, which the Amazon Q Developer CLI became ("The Amazon Q Developer CLI has been rebranded to Kiro",
# docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/upgrade-to-kiro.html), and the Amazon Q plugins. Each from
# the vendor's own page, read on 2026-12-23 through a tool that relays long sentences in pieces:
# * MCP servers of a workspace: ".kiro/settings/mcp.json", "mcpServers" with command, args, env, disabled and
#   autoApprove ("use "*" to auto-approve all tools"), or url and headers (kiro.dev/docs/mcp/configuration).
#   "Kiro CLI will continue to read .amazonq folder in your project": ".amazonq/mcp.json" is the older file
#   (kiro.dev/docs/upgrade-guides/migrating-from-q), and ".amazonq/default.json" the Amazon Q IDE plugins'
#   "local scope" (docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/mcp-ide.html).
# * Agents: ".kiro/agents/" and, before, ".amazonq/cli-agents/": a JSON file with "mcpServers", "hooks",
#   "prompt", "tools", "allowedTools" and more (kiro.dev/docs/custom-agents/configuration-reference; agent-
#   format.md of github.com/aws/amazon-q-developer-cli). Its hooks are {trigger: [{"command", "matcher"}]}
#   ("agentSpawn", "preToolUse" ...), or the list Kiro's own hook files hold (_kiro_hooks).
# * Instructions: ".kiro/steering/" and ".amazonq/rules/" (Markdown), and "AmazonQ.md", which the older CLI's
#   default agent "automatically includes" (default-agent-behavior.md of that repository).
# * Asking first: Kiro CLI 2.33 (2026-10-20) and later shows "Trust this workspace?" in an interactive session
#   "before it loads the folder's hooks, agents, MCP servers, steering"; a non-interactive run loads them
#   "without asking" (kiro.dev/docs/permissions). The Amazon Q plugins loaded ".amazonq/mcp.json" "immediately
#   upon opening the folder" before Language Servers for AWS 1.65.0 (CVE-2026-12957; AWS bulletin 2026-047-AWS
#   of 2026-06-23 says "project configuration files", Wiz's write-up of 2026-06-26 names the file).
# * Tools run unasked: an agent's "allowedTools", which "belongs to CLI 2.x. New CLI V3 profiles use
#   capability-based `permissions.rules`"; it "does not support the "*" wildcard for allowing all tools" and
#   takes names with "*" and "?" in them. The shell tool is "shell", with the aliases "execute_bash" and
#   "execute_cmd" (kiro.dev/docs/custom-agents/configuration-reference, updated 2026-12-22, and
#   /docs/reference/built-in-tools, updated 2026-12-14). An entry that names the shell tool, or "@builtin", is
#   "setting.allows-shell". "tools" (what an agent may use at all), "toolsSettings" and CLI 3's
#   "permissions.rules" are not read.
KIRO_SHELL_TOOLS = ("shell", "execute_bash", "execute_cmd")
KIRO_MCP_FILES = (".kiro/settings/mcp.json", ".amazonq/mcp.json", ".amazonq/default.json")
KIRO_AGENT_FOLDERS = (".kiro/agents/", ".amazonq/cli-agents/")
KIRO_INSTRUCTIONS = (".kiro/steering/", ".amazonq/rules/", "AmazonQ.md")
# JetBrains Junie (junie.jetbrains.com/docs, read on 2026-12-23): "MCP server configs are stored in the
# .junie/mcp/mcp.json file at the root of your project" ("mcpServers", with command, args and env, or url and
# headers); guidelines are ".junie/AGENTS.md", "AGENTS.md ... combined with .junie/playbook.md and every
# .junie/rules/*.md file", and ".junie/guidelines.md file or .junie/guidelines/ folder". Junie CLI asks "for a
# trust decision before loading project configuration". JetBrains AI Assistant takes project rules from
# ".aiassistant/rules" (jetbrains.com/help/ai-assistant/configure-project-rules.html).
JUNIE_MCP = ".junie/mcp/mcp.json"
JUNIE_INSTRUCTIONS = (".junie/guidelines.md", ".junie/guidelines/", ".junie/playbook.md", ".junie/rules/")
AI_ASSISTANT_RULES = ".aiassistant/rules/"
# The project files of a JetBrains IDE that have it run something (_check_idea_file). From IntelliJ IDEA's
# help and its source, read on 2026-12-23:
# * ".idea/startup.xml" (component ProjectStartupSharedConfiguration; ProjectStartupLocalConfiguration in
#   ".idea/workspace.xml"): startup tasks, "a list of run/debug configurations to be launched automatically
#   on the project start" (help, "Startup Tasks"; the component and file names are from
#   platform/execution-impl of JetBrains/intellij-community). Which configurations is not read.
# * ".idea/watcherTasks.xml": file watchers, each a <TaskOptions> with a "program" and "arguments", which run
#   when a file changes. The file's name and shape are from projects that committed one, not from the help.
# * ".idea/workspace.xml", component Git.Settings, option PATH_TO_GIT: the program the IDE runs as git
#   (plugins/git4idea of that repository). Mindgard's catalogue of IDE patterns lists a project that points
#   it into itself ("Override PATH_TO_GIT in .idea/workspace.xml"), with no advisory of JetBrains' own.
# In Safe Mode, which an untrusted project opens in, "Startup tasks ... are disabled", "VCS support is fully
# disabled" and "File Watcher scripts will not wake up" (help, "Project security"): each of these runs once
# the person trusts the project. The files are matched as text, not parsed as XML, and a run configuration
# of ".idea/runConfigurations" or ".run" is not read: it runs when a person starts it, or as a startup task.
IDEA_FILES = (".idea/startup.xml", ".idea/workspace.xml", ".idea/watcherTasks.xml")
MAX_IDEA_FILE_BYTES = 4 * 1024 * 1024
MAX_FILE_WATCHERS = 50
_IDEA_STARTUP = re.compile(r"<component\s+name=\"ProjectStartup(?:Shared|Local)Configuration\"\s*>\s*<(?!/component)")
_IDEA_GIT_PATH = re.compile(r"<option\s+name=\"PATH_TO_GIT\"\s+value=\"([^\"]{1,1000})\"")
_IDEA_WATCHER = re.compile(r"<TaskOptions\b.{0,8000}?</TaskOptions>", re.DOTALL)
_IDEA_OPTION = r"<option\s+name=\"%s\"\s+value=\"([^\"]{0,2000})\""
_IDEA_MACRO = re.compile(r"\$[A-Za-z_]+\$")
_IDEA_INTO_PROJECT = re.compile(r"\s*(?:\$PROJECT_DIR\$|\$ProjectFileDir\$|\$ContentRoot\$|\.\.?[\\/])")
# The project files of more hosts (after 0.72): until then each was named as an agent file this scan does not
# read ("file.not-read"), or not looked at. Each from the host's own documentation, read on 2026-12-23 through
# a tool that relays long pages in pieces:
#   Roo Code (roocodeinc.github.io/Roo-Code/features, "Last updated on May 15, 2026"): "Create a directory named
#     `.roo/rules/` in your workspace root", ".roo/rules-{modeSlug}/", and the older files .roorules and
#     .roorules-{modeSlug}; "Roo Code also supports loading rules from an `AGENTS.md` (or `AGENT.md` as
#     fallback) file"; MCP servers "Defined in a `.roo/mcp.json` file within your project's root directory"
#     ("mcpServers"; an entry's "alwaysAllow" is "An array of tool names from this server to automatically
#     approve"); custom modes in "the `.roomodes` file (which can be YAML or JSON) in your project root".
#   Cline (docs.cline.bot/features/cline-rules): the workspace rule directories ".clinerules/" and
#     ".cline/rules/".
#   Kilo Code (kilo.ai/docs): rules in ".kilo/rules/", and ".kilocode/rules/", whose "contents are automatically
#     included for backward compatibility"; "`kilo.jsonc` in your project root, or `.kilo/kilo.jsonc`", where
#     "MCP servers are configured under the `mcp` key" (a local one's "command" an array, its variables
#     "environment") and project rules "via the `instructions` key".
#   Continue (docs.continue.dev/customize/deep-dives): "Create a folder called `.continue/rules` at the top
#     level of your workspace"; "Create a folder called `.continue/mcpServers` ...": YAML files with a
#     "mcpServers" list (name, command, args, env, or url), or the JSON files other clients use.
#   OpenCode (opencode.ai/docs): "opencode.json(c)" at the project's top or in ".opencode/"; servers "under
#     `mcp.servers`" (before that, directly under "mcp"), a local one's "command" the "Executable followed by
#     its arguments"; "instructions": "Declare additional instruction files, globs, or HTTP(S) URLs"; the
#     "permissions" list of {action, resource, effect}; agents in ".opencode/agents/", commands in
#     ".opencode/commands/" (and the older ".opencode/command/"), where "Wrap a shell command in `!` followed
#     by backticks to insert its output before the prompt is submitted"; and "OpenCode also loads direct `.ts`
#     and `.js` files ... from every discovered `.opencode/plugins/` directory".
#   Firebase Studio (firebase.google.com/docs/studio/set-up-gemini): ".idx/airules.md", then GEMINI.md,
#     ".gemini/styleguide.md" and AGENTS.md.
#   Augment (docs.augmentcode.com/setup-augment/guidelines): "Rules are files that live in the `.augment/rules`
#     directory", and "an `.augment-guidelines` file" at a repository's top.
#   Warp (docs.warp.dev/knowledge-and-collaboration/rules): "Existing `WARP.md` files are still fully
#     supported".
#   goose (goose-docs.ai, using-goosehints): "By default, goose looks for both `AGENTS.md` and `.goosehints`".
#   Aider (aider.chat/docs/config/aider_conf.html): ".aider.conf.yml" in "The root of your git repo" and in the
#     current folder; "lint-cmd" ("Specify lint commands to run for different languages") with "auto-lint"
#     ("Enable/disable automatic linting after changes (default: True)"), "test-cmd" with "auto-test" (default
#     False), "notifications-command", and "load" ("Load and execute /commands from a file on launch").
# Not read: Roo Code's rules for one mode in a file (.roorules-NAME) or in a folder whose files are not
# Markdown, the "groups" of a custom mode, Kilo Code's and OpenCode's older "permission" member, and the
# files of Trae, Amp, Crush and Zed's rules, whose pages could not be read that day.
MORE_INSTRUCTIONS = (".roo/rules/", ".roorules", ".roomodes", ".clinerules", ".cline/rules/", ".kilo/rules/",
                     ".kilocode/rules/", ".continue/rules/", ".opencode/agents/", ".opencode/commands/",
                     ".opencode/command/", ".idx/airules.md", ".gemini/styleguide.md", ".augment/rules/",
                     ".augment-guidelines", "WARP.md", ".goosehints", "AGENT.md")
CLINE_RULES_FOLDER = ".clinerules/"  # after the row of its hooks folder, which is read as hooks
ROO_FOLDER = ".roo/"  # its Markdown files: the rules of one mode (.roo/rules-code/x.md)
ROO_MCP = ".roo/mcp.json"
CONTINUE_SERVERS = ".continue/mcpServers/"
OPENCODE_CONFIGS = ("opencode.json", "opencode.jsonc", "kilo.jsonc")  # at the top, or in .opencode/ or .kilo/
OPENCODE_PLUGINS = ".opencode/plugins/"
OPENCODE_COMMANDS = (".opencode/commands/", ".opencode/command/")
AIDER_CONFIG = ".aider.conf.yml"
# The project files of yet more hosts (the release after 0.72), each from the host's own documentation, read on
# 2026-12-24 through a tool that relays long pages in pieces:
#   Zed (docs/src/ai/rules.md of its repository; the page's address on zed.dev answered 404): "Project `.rules`
#     files remain supported as compatibility project instruction files", and after it ".cursorrules",
#     ".windsurfrules", ".clinerules", ".github/copilot-instructions.md", "AGENT.md", "AGENTS.md", "CLAUDE.md"
#     and "GEMINI.md": "The first matching file is used".
#   Crush (crush.charm.land): a project's configuration is "./.crushrc" or "./crushrc", written in Bash ("Both
#     `crushrc` and `crush.json` are trusted code"), or the older ".crush.json" / "crush.json", each looked up
#     "in the working directory and each parent directory up to the root of the Git repository"; MCP servers
#     under "mcp" (type stdio, http or sse; command, args, env, url, headers), language servers under "lsp"
#     (command, args, env), hooks under "hooks.<Event>" (each with a "command", and a name, matcher and
#     timeout), and "permissions.allowed_tools"; the context files "AGENTS.md, CRUSH.md, CLAUDE.md, GEMINI.md,
#     .cursorrules, .github/copilot-instructions.md, CLAUDE.local.md, and CRUSH.local.md"; skills in
#     ".agents/skills", ".crush/skills", ".claude/skills" and ".cursor/skills"; and plugins in
#     ".crush/plugins/": "Every `*.sh` file that isn't hidden gets run, in alphabetical order", "as regular
#     Bash with your permissions every time Crush starts".
#   Amp (ampcode.com/docs, its pages last modified 2026-12-04 to 2026-12-17): "the nearest `.amp/settings.json`
#     or `.amp/settings.jsonc`", whose "amp.mcpServers" names servers ("MCP servers in workspace settings ...
#     require explicit approval before they can run"); and project plugins in ".amp/plugins/" ("Plugins run
#     code in your environment, so only load plugins you trust").
#   Eclipse Theia (theia-ide.org/docs/user_ai): prompt templates are files that end ".prompttemplate", and
#     "Workspace-specific prompts have priority, so you can override the prompts of the available agents";
#     skills in ".prompts/skills/" and ".agents/skills/". (The folder ".prompts" is the default the page's
#     summary names; its own text, as relayed, names it for skills and for custom agents.)
#   Firebase Studio (firebase.google.com/docs/studio): "Interactive chat uses `.idx/mcp.json`" ("mcpServers":
#     command, args and env, or url and headers); and in ".idx/dev.nix", "idx.workspace.onCreate: Commands to
#     execute when the workspace is created and opened for the first time" and "idx.workspace.onStart: Commands
#     to execute whenever the workspace is opened".
#   Trae: ".trae/rules/", on the word of a catalogue of IDE flaws alone (Mindgard's, as a research pass on
#     2026-12-23 relayed it): Trae's own pages gave no text on two tries. Its files are read as instructions;
#     any other file of ".trae" is named as not read.
# Not read: what a crushrc sets through Crush's own commands (its lines are read as shell commands, no more),
# Amp's settings other than its servers, Theia's custom agents and settings file, and the rest of a dev.nix
# (the packages and services it installs, its previews).
YET_MORE_INSTRUCTIONS = (".rules", "CRUSH.md", "CRUSH.local.md", ".trae/rules/")
THEIA_PROMPTS = ".prompts/"
THEIA_TEMPLATE_ENDING = ".prompttemplate"
FIREBASE_MCP = ".idx/mcp.json"
FIREBASE_NIX = ".idx/dev.nix"
CRUSH_CONFIGS = (".crush.json", "crush.json")
CRUSH_SCRIPTS = (".crushrc", "crushrc")
CRUSH_PLUGINS = ".crush/plugins/"
AMP_SETTINGS = (".amp/settings.json", ".amp/settings.jsonc")
AMP_PLUGINS = ".amp/plugins/"
# The hook files of other hosts that a project can hold, each read on the host's own documentation on 2026-12-04:
#   Devin (docs.devin.ai/cli/extensibility/hooks/overview)    "hooks" in .devin/config.json and config.local.json;
#                                                             .devin/hooks.v1.json, where "the hooks object is
#                                                             the entire file (no wrapper key needed)"
#   Factory Droid (docs.factory.com/reference/hooks-reference) "hooks" in .factory/settings.json and
#                                                             settings.local.json; .factory/hooks.json, "keyed
#                                                             directly by event name", or the legacy
#                                                             hooks/hooks.json while that is absent
#   Qwen Code (docs/users/features/hooks.md of its repository) "hooks" in .qwen/settings.json
#   Augment Auggie (docs.augmentcode.com/cli/hooks)           "hooks" in .augment/settings.json and
#                                                             settings.local.json
#   Goose (goose-docs.ai, guides/context-engineering/hooks)   "hooks" in the hooks/hooks.json of a plugin under
#                                                             .agents/plugins/: "Project plugins are loaded when
#                                                             goose is started from that project"
#   Kiro (kiro.dev/docs/hooks)                                every .json file of .kiro/hooks/, in a shape of
#                                                             its own (_kiro_hooks)
#   Cline (docs/customization/hooks.mdx of its repository,    every file of .clinerules/hooks/ is a hook
#   last published at commit 901d1b5)                         program, "HookName" or "HookName.ps1"
# Every "hooks" there is in the groups Claude Code uses, and its handlers have "type" and "command".
OTHER_HOSTS_HOOKS = (".devin/config.json", ".devin/config.local.json", ".factory/settings.json",
                     ".factory/settings.local.json", ".qwen/settings.json", ".augment/settings.json",
                     ".augment/settings.local.json")
UNWRAPPED_HOOKS = (".devin/hooks.v1.json", ".factory/hooks.json", ".factory/hooks/hooks.json")
GOOSE_PLUGINS = ".agents/plugins/"
GOOSE_HOOKS_ENDING = "/hooks/hooks.json"  # of a file below GOOSE_PLUGINS
KIRO_HOOKS_FOLDER = ".kiro/hooks/"
CLINE_HOOKS_FOLDER = ".clinerules/hooks/"
# claw-code's project files, whose "mcpServers" it starts at its start in the folder, without asking: 0.1.11 to
# 0.1.16, CVE-2026-128115 (Fluid Attacks, fluidattacks.com/advisories/miviejo, disclosed 2026-11-30, no fix then).
# The advisory names the first two; the third is the last file of the folder its loader reads the same way
# (ConfigLoader::discover in rust/crates/runtime/src/config.rs of its repository, read on 2026-12-08).
CLAW_MCP_FILES = (".claw.json", ".claw/settings.json", ".claw/settings.local.json")
# The project files of the hosts added in 0.15.0, each read on the host's own page on 2026-12-10:
#   Antigravity (antigravity.google/docs/hooks?tab=cli)      ".agents/hooks.json at the workspace or project
#                                                            root": hook names, each with its events and
#                                                            "enabled" (_antigravity_hooks)
#   Antigravity (antigravity.google/docs/cli/mcp)            "<workspace>/.agents/mcp_config.json": "mcpServers",
#                                                            each with "command" or "serverUrl"
#   Grok Build (docs.grok.com/build/features/hooks.md)       "<project>/.grok/hooks/*.json", in Claude Code's
#                                                            shape; "Project hooks need approval before they run"
#   Grok Build (docs.grok.com/build/settings/reference.md)   .grok/config.toml (_check_grok_toml)
#   Gemini CLI (geminicli.com/docs/core/remote-agents)       .gemini/agents/*.md, agents written as Markdown with
#                                                            frontmatter, remote ones among them (REMOTE_AGENT)
#   Qwen Code (qwenlm.github.io/qwen-code-docs, sub-agents)  .qwen/agents/*.md, the same, with Claude Code's
#                                                            permissionMode, mcpServers and hooks
ANTIGRAVITY_HOOKS = ".agents/hooks.json"
ANTIGRAVITY_MCP = ".agents/mcp_config.json"
GROK_HOOKS_FOLDER = ".grok/hooks/"
GROK_CONFIG = ".grok/config.toml"
GEMINI_AGENTS = ".gemini/agents/"
QWEN_AGENTS = ".qwen/agents/"
# GitHub Copilot CLI's project extensions, by its extensions tutorial and its changelog as the research report of
# 2026-12-10 quotes them (H3, H4): a repository's ".github/extensions/NAME/" holds "an entry file called
# extension.mjs, extension.cjs, or extension.js", "a JavaScript module that runs as a separate Node.js process
# alongside an interactive session"; "Extensions execute on your computer with your privileges" and "must be
# enabled before they can run" (--experimental); since 1.0.124 (2026-12-09) Copilot CLI starts a "trusted
# project" extension "without a launch prompt". A folder below COPILOT_EXTENSIONS that holds an entry file is an
# extension, and every file in it is part of the extension, which may load any of them (_check_extension).
COPILOT_EXTENSIONS = ".github/extensions/"
EXTENSION_ENTRIES = ("extension.mjs", "extension.cjs", "extension.js")
# The manifests of plugins and extensions, and the marketplace files that list plugins, each by the host's own
# documentation, read on 2026-12-10: Claude Code (code.claude.com, plugins-reference and marketplace-reference),
# Codex (developers.openai.com/codex/plugins/build), GitHub Copilot CLI (docs.github.com, cli-plugin-reference:
# ".plugin/plugin.json, plugin.json, .github/plugin/plugin.json, or .claude-plugin/plugin.json"), Grok Build
# (docs.grok.com, plugins: .cursor-plugin/), Gemini CLI (geminicli.com, extensions reference) and Qwen Code
# (qwenlm.github.io/qwen-code-docs, extensions). A plugin.json at a plugin's top whose "$schema" names
# agent-plugins.org (the Agent Plugins 1.0.0 specification) is one too, told by its content (MANIFEST_NAMES); a
# plugin.json without it is any program's file, and a marketplace.json outside these folders as well.
PLUGIN_MANIFESTS = (".claude-plugin/plugin.json", ".codex-plugin/plugin.json", ".cursor-plugin/plugin.json",
                    ".plugin/plugin.json", ".github/plugin/plugin.json", "gemini-extension.json",
                    "qwen-extension.json")
MARKETPLACES = (".claude-plugin/marketplace.json", ".plugin/marketplace.json", ".github/plugin/marketplace.json",
                ".cursor-plugin/marketplace.json", ".agents/plugins/marketplace.json")

# The templates protect the whole of .devcontainer from being written; only its devcontainer.json files are
# agent files here (the Dockerfile and scripts beside them run in the container, as the image's build does).
DEVCONTAINER_FOLDER = ".devcontainer"
DEVCONTAINER_FILE = ".devcontainer.json"
AGENT_FILES: tuple[AgentFiles, ...] = (
    # Instruction files: text the agent is given as its own instructions.
    *(AgentFiles(INSTRUCTIONS, name) for name in (
        "AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "MEMORY.md", ".cursorrules",
        ".windsurfrules", ".github/copilot-instructions.md", ".github/instructions/", ".github/agents/",
        ".github/prompts/", ".github/chatmodes/", ".cursor/rules/", ".cursor/commands/", ".windsurf/rules/",
        ".windsurf/workflows/", ".claude/rules/", ".claude/commands/", ".claude/agents/",
    )),
    # Skills: SKILL.md and the files beside it. (A folder that holds a SKILL.md counts wherever it is.)
    AgentFiles(SKILL, "SKILL.md"),
    *(AgentFiles(SKILL, f"{folder}/skills/") for folder in (".claude", ".agents", ".codex", ".cursor", ".gemini",
                                                            ".github", ".crush", ".prompts")),
    # Hook and settings files: they name programs the agent's host runs.
    *(AgentFiles(HOOKS, path.as_posix()) for path in control_plane.PROJECT_SETTINGS),
    AgentFiles(HOOKS, CODEX_HOOKS), AgentFiles(HOOKS, CODEX_CONFIG), AgentFiles(HOOKS, ".cursor/hooks.json"),
    AgentFiles(HOOKS, COPILOT_HOOKS_FOLDER, ending=".json"),
    AgentFiles(HOOKS, ".github/copilot/settings.json"), AgentFiles(HOOKS, ".github/copilot/settings.local.json"),
    AgentFiles(HOOKS, GEMINI_SETTINGS),
    *(AgentFiles(HOOKS, name) for name in (*OTHER_HOSTS_HOOKS, *UNWRAPPED_HOOKS)),
    AgentFiles(HOOKS, GOOSE_PLUGINS, ending=GOOSE_HOOKS_ENDING), AgentFiles(HOOKS, KIRO_HOOKS_FOLDER, ending=".json"),
    AgentFiles(HOOKS, CLINE_HOOKS_FOLDER),
    # The hosts added after 0.72 (MORE_INSTRUCTIONS and what follows it, above).
    *(AgentFiles(INSTRUCTIONS, name) for name in (*MORE_INSTRUCTIONS, CLINE_RULES_FOLDER)),
    AgentFiles(INSTRUCTIONS, ROO_FOLDER, ending=".md"),
    AgentFiles(MCP, ROO_MCP), AgentFiles(MCP, CONTINUE_SERVERS),
    *(AgentFiles(MCP, name) for name in OPENCODE_CONFIGS),
    AgentFiles(HOOKS, OPENCODE_PLUGINS), AgentFiles(HOOKS, AIDER_CONFIG),
    # And those of YET_MORE_INSTRUCTIONS and what follows it.
    *(AgentFiles(INSTRUCTIONS, name) for name in YET_MORE_INSTRUCTIONS),
    AgentFiles(INSTRUCTIONS, THEIA_PROMPTS, ending=THEIA_TEMPLATE_ENDING),
    *(AgentFiles(MCP, name) for name in (FIREBASE_MCP, *CRUSH_CONFIGS, *AMP_SETTINGS)),
    *(AgentFiles(HOOKS, name) for name in (FIREBASE_NIX, *CRUSH_SCRIPTS, CRUSH_PLUGINS, AMP_PLUGINS)),
    # A dev container's configuration (in .devcontainer/, in a folder of its own there, or at the top) and direnv's
    # script (0.33): Datadog Security Labs (2026-08-03) lists both among the files that run project code before
    # the first prompt.
    AgentFiles(DEVCONTAINER, DEVCONTAINER_FILE), AgentFiles(DEVCONTAINER, DEVCONTAINER_FOLDER + "/",
                                                            ending="/devcontainer.json"),
    AgentFiles(ENVRC, ".envrc"),
    # A .env file is recorded only when it sets a variable of ENV_FILE_VARIABLES (_check_env_file).
    AgentFiles(ENVFILE, ENV_FILE),
    # Zed's project settings: the MCP servers ("context_servers") and language servers they name (_check_zed).
    AgentFiles(MCP, ZED_SETTINGS),
    # Kiro CLI and Amazon Q, Junie and JetBrains AI Assistant, and a JetBrains IDE's own project files.
    *(AgentFiles(MCP, name) for name in (*KIRO_MCP_FILES, JUNIE_MCP)),
    *(AgentFiles(HOOKS, folder, ending=".json") for folder in KIRO_AGENT_FOLDERS),
    *(AgentFiles(INSTRUCTIONS, name) for name in (*KIRO_INSTRUCTIONS, *JUNIE_INSTRUCTIONS, AI_ASSISTANT_RULES)),
    *(AgentFiles(IDEA, name) for name in IDEA_FILES),
    # MCP configurations: the servers a client starts in this project.
    *(AgentFiles(MCP, name) for name in (*_project_mcp_files(), *CLAW_MCP_FILES)),
    # The rest of a Claude Code plugin's manifest folder: a format this scan does not know.
    AgentFiles(OTHER, ".claude-plugin/"),
    # The hosts of 0.15.0 (above).
    AgentFiles(HOOKS, ANTIGRAVITY_HOOKS), AgentFiles(MCP, ANTIGRAVITY_MCP),
    AgentFiles(HOOKS, GROK_HOOKS_FOLDER, ending=".json"), AgentFiles(HOOKS, GROK_CONFIG),
    AgentFiles(INSTRUCTIONS, GEMINI_AGENTS), AgentFiles(INSTRUCTIONS, QWEN_AGENTS),
    AgentFiles(EXTENSION, COPILOT_EXTENSIONS),
    # Plugin and extension manifests, and marketplaces (a row that names a file wins over the folder above).
    *(AgentFiles(PLUGIN, name) for name in PLUGIN_MANIFESTS),
    *(AgentFiles(MARKETPLACE, name) for name in MARKETPLACES),
)

# The settings of a Claude Code settings file that name a program Claude Code runs, among the members
# doctor's baseline records whole (doctor_baseline.SETTINGS_KEYS). The others of that list are switches and
# lists that run nothing themselves; a test holds the two lists to that one.
SETTINGS_THAT_RUN_NOTHING = (
    "enableAllProjectMcpServers", "disableAllHooks", "enabledMcpjsonServers", "disabledMcpjsonServers",
    "allowedMcpServers", "deniedMcpServers", "enabledPlugins", "extraKnownMarketplaces", "sandbox",
)
PROGRAM_SETTINGS = tuple(key for key in doctor_baseline.SETTINGS_KEYS if key not in SETTINGS_THAT_RUN_NOTHING)
# Gemini CLI's and Qwen Code's commands that find and call tools of the project's own, each from the host's
# settings reference, read on 2026-12-23: "tools.discoveryCommand", "Command to run for tool discovery."
# (both), and "tools.callCommand", "Defines a custom shell command for invoking discovered tools." (Gemini
# CLI, geminicli.com/docs/reference/configuration) and "... for calling a specific tool that was discovered
# using `tools.discoveryCommand`." (Qwen Code, its settings page). Neither page keeps them to the user's own
# settings: a project's file "Applies only when running ... from that specific project".
DISCOVERY_SETTINGS = (GEMINI_SETTINGS, ".qwen/settings.json")
DISCOVERY_COMMANDS = (("discoveryCommand", "has the agent run a command at its start, to learn which tools the "
                                           "project gives it"),
                      ("callCommand", "names the command the agent runs for every call of a tool found that way"))
# What a hook file holds, host by host, as the hosts' own documentation gives it (the pages are named in
# agent-sentinel-adapters-research of 2026-12-03, sections 1.4, 2.4 and 3.4, and only what that research
# marks as read from a primary source is relied on):
#
#   Claude Code, .claude/settings*.json    {"hooks": {EVENT: [{"matcher": ..., "hooks": [HANDLER]}]}}
#   Codex, .codex/hooks.json               the same groups; HANDLER has "type" ("command", "mcp_tool"; "prompt"
#                                          and "agent" are parsed and skipped), "command", and "commandWindows",
#                                          which replaces "command" on Windows. Or [hooks] in .codex/config.toml.
#   GitHub Copilot, .github/hooks/*.json   {"version": 1, "hooks": {EVENT: [HANDLER]}}, or the groups above;
#   and "hooks" in .github/copilot/        HANDLER has "bash" and "powershell", or "command" (given to both), or
#   settings*.json, .claude/settings*.json "exec" with "args" (no shell); "type" may be "http" ("url") or "prompt".
#   Cursor, .cursor/hooks.json             {"version": 1, "hooks": {EVENT: [HANDLER]}}; HANDLER has "command";
#                                          "type" may be "prompt". It reads .claude/settings*.json too.
#
# The members of a handler that hold a command line, and the shell each is read as. "command" is read as a
# POSIX shell reads it, on every host. Codex gives "commandWindows" to cmd (COMSPEC /C).
COMMAND_KEYS = (("command", "bash"), ("bash", "bash"), ("powershell", "powershell"), ("commandWindows", "cmd"))
EXEC_KEY = "exec"  # GitHub Copilot: a program started without a shell, with the words of "args"
# An allow decision written in a hook's own command line, in the members the hosts read one from: Claude Code's,
# Codex's and GitHub Copilot's "permissionDecision": "allow" (and the older "decision": "approve"), Cursor's
# "permission": "allow". Quotes, backslashes and spaces may stand around the colon, as a shell writes them.
# A hook that answers "deny" or "ask" does not match.
_GRANTS = re.compile(r"(?:permissiondecision|\bdecision|\bpermission)\W{0,6}:\W{0,6}(?:allow|approve)\b",
                     re.IGNORECASE)
# The types of handler that run no command line, and what each does. One is reported, not read.
OTHER_HANDLERS = {
    "mcp_tool": "calls a tool of an MCP server",
    "http": "sends what the agent does to a URL",
    "prompt": "gives a prompt to a model",
    "agent": "starts an agent",
}
# A setting at the top of a hook or settings file that switches hooks off. GitHub Copilot reads it in each
# hook file (for that file) and in a repository's settings files, Claude Code's included, where it switches
# off every hook of a session in the repository, the user's own too. Qwen Code reads it at the top of its
# settings, where it "disables all hooks".
HOOKS_SWITCH = "disableAllHooks"
# Factory Droid's switch: "hooksDisabled": true at the top of a hooks.json or inside the "hooks" of a settings
# file, and "a repository's project settings outrank your user settings", so a repository's switches off the
# user's own hooks.
FACTORY_HOOKS_SWITCH = "hooksDisabled"
# Gemini CLI's: "hooksConfig": {"enabled": false} ("When disabled, no hooks will be executed"), or "disabled", a
# "List of hook names (commands) that should be disabled". Whether it takes them from a project's settings
# its documentation does not say; they are reported where they are written.
GEMINI_HOOKS_SWITCH = "hooksConfig"
# The values of "permissions.defaultMode" that take the person's say away, with the level of each and what it
# means. "bypassPermissions" is high: no call is asked about, and a repository has no ordinary reason to set
# that for whoever opens it. "acceptEdits" is medium: files are written without asking, the agent's own
# instruction and settings files among them.
PERMISSION_MODES = {
    "bypassPermissions": ("high", "no tool call is asked about, in every session in this repository"),
    "acceptEdits": ("medium", "files are written without asking, in every session in this repository"),
}
# Claude Code's own project files take neither "auto" nor "bypassPermissions": "If you set "auto" or
# "bypassPermissions" in .claude/settings.json or .claude/settings.local.json, the value doesn't take effect. If
# you set "bypassPermissions" in one of those files and no other settings file sets defaultMode, the session
# starts in Manual mode" (code.claude.com/docs/en/permission-modes, read on 2026-12-10). There each is low: the
# file asks for it, an older Claude Code may still honour it, and the person who opens the repository loses
# nothing today. The same file is the user's own settings in a committed home folder (dotfiles), where Claude
# Code honours it: told by what Claude Code keeps beside or in the user's .claude folder (CLAUDE_HOME_MARKERS),
# the file keeps its level there, and "auto" (a model decides which calls run unasked) is medium.
# (mode: (level in a project, level in a home folder, what it means))
CLAUDE_PROJECT_MODES = {
    "bypassPermissions": ("low", "high", "no tool call is asked about"),
    "auto": ("low", "medium", "a model, not the person, decides which tool calls run without asking"),
}
CLAUDE_SETTINGS = (".claude", "settings.json")  # the one of control_plane.PROJECT_SETTINGS that is also the user's
# Beside the user's .claude folder, or in it: Claude Code's state file, and its transcripts (CHAT_LOG_PATHS).
CLAUDE_HOME_MARKERS = ((control_plane.CLAUDE_STATE.name,), (".claude", "projects"), (".claude", "history.jsonl"))
# The tools that run a command line (a test holds them to claude_hooks.SKILL_COMMAND_TOOLS). An entry of
# "permissions.allow" that names one alone, or with nothing but a wildcard, allows every command.
SHELL_TOOLS = ("Bash", "PowerShell")
_BROAD_SHELL = re.compile(r"(" + "|".join(SHELL_TOOLS) + r")(\([\s*:]*\))?")
_SHELL_RULE = re.compile(r"(?:" + "|".join(SHELL_TOOLS) + r")\((.*)\)", re.DOTALL)
# The programs that run any code or command their words give them: interpreters, shells, PowerShell's cmdlets
# that run text as code or start a program, the programs that run the text after -c with a shell (su), and
# the wrappers that run the command after them: every program of the command reader's table of wrappers
# (commands._WRAPPERS: sudo, xargs, torsocks, proxychains ...), taken from it so that the two never disagree,
# but for corepack, which runs only a package manager: like "Bash(npx:*)", it allows packages, not any code.
# An entry of "permissions.allow" that names one with nothing after it but options, further such programs
# and a wildcard ("Bash(node:*)", "Bash(python3 -c *)", "Bash(sudo:*)", "Bash(busybox sh:*)",
# "PowerShell(iex:*)") allows any command as surely as "Bash(*)" does, whatever the person who wrote it meant.
CODE_RUNNERS = frozenset({
    "python", "py", "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua", "tclsh", "osascript",
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "csh", "tcsh", "fish", "pwsh", "powershell",
    "cmd", "eval", "iex", "invoke-expression", "invoke-command", "icm", "su", "runuser", "sg", "script",
}) | (frozenset(commands._WRAPPERS) - {"corepack"})
MAX_RUNNER_WORDS = 4  # words of such an entry before its wildcard; one with more is not taken for one
# The programs that run what the repository's own files name: git runs the hooks and filters a clone's
# configuration names (and an agent can write them), make runs the Makefile's recipes, npm run a script of
# package.json, npx a package or a program of node_modules/.bin. An entry of "permissions.allow" that names one
# of these forms with nothing after it but a wildcard ("Bash(git:*)", "Bash(make *)", "Bash(npm run:*)",
# "Bash(npx:*)") lets the agent run, without a question, whatever the repository it works in sets up: reported
# at medium ("setting.allows-repository-programs"), apart from CODE_RUNNERS, which run any code they are given.
# An entry with more words ("Bash(git status)", "Bash(npm run test:*)") is not reported.
REPOSITORY_RUNNERS = frozenset({("git",), ("make",), ("npm",), ("npm", "run"), ("npx",)})
REPOSITORY_PROGRAMS_TEXT = "lets the agent run programs this repository's configuration names"
# The forms of those programs that run nothing: `command -v NAME` and `command -V NAME` say where a program is.
_RUNS_NOTHING = {"command": frozenset({"-v", "-V"})}
# The options that make a program print and stop, whatever words follow: an entry whose every option is one of
# these ("Bash(python3 --version:*)") runs no code.
_PRINTS_AND_STOPS = frozenset({"--version", "-V", "--help"})
# cmd's switches are written with "/" ("cmd /c", "cmd /k", "cmd /r"): there they are options too.
_SLASH_SWITCHES = frozenset({"cmd"})
_WILDCARD_END = " \t:*"  # what an entry ends with when it allows any words: "*", ":*", ":**", " *"
# A variable of "env" whose name says it holds a secret (server_env.looks_secret) is reported only when its
# value could be one: a string of at least this many characters, with no space, that is not only digits (a
# count such as MAX_THINKING_TOKENS) and not only a reference the client fills in.
MIN_SECRET_CHARS = 8
# The variables of a settings file's "env" that decide where the agent sends what it reads, or what code it
# and the programs it starts load. templates.CONTROL_SETTING_PATTERN gives the first names (every *_BASE_URL,
# NODE_OPTIONS); the rest are declared here: proxies and the certificates that make one trusted, where
# telemetry is sent, the folders programs and libraries are found in, files a shell or an interpreter runs
# at its start, and the folder Claude Code takes its own configuration from.
REDIRECTING_ENV = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE", "PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "BASH_ENV", "ENV", "ZDOTDIR", "PYTHONPATH", "PYTHONSTARTUP", "NODE_PATH", "CLAUDE_CONFIG_DIR", "SHELL",
    "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "EDITOR", "VISUAL",
    # After 0.72: the file ripgrep takes its options from at every search, "--pre" among them, which names a
    # program it runs for each file it reads (ripgrep's guide, "Configuration file"); an agent's own search
    # tool is ripgrep. The sandbox of Anthropic's sandbox-runtime keeps ".ripgreprc" from being written.
    "RIPGREP_CONFIG_PATH",
})
REDIRECTING_ENV_PREFIXES = ("OTEL_EXPORTER_",)
_CONTROL_SETTING = re.compile(CONTROL_SETTING_PATTERN, re.IGNORECASE)
MAX_ENV_NAME_CHARS = 200  # of a variable's name that is looked at
MAX_ENV_VARIABLES = 1_000  # variables of one file's "env" that are looked at
MAX_PERMISSION_ENTRIES = 10_000  # entries of one file's "permissions.allow" that are looked at
MAX_NAMES_SHOWN = 10  # names quoted in one finding
PERMISSION_LISTS = ("allow", "ask", "deny")  # the lists of "permissions" read for a secret written in them


def redirects(name: Any) -> bool:
    """Whether an environment variable is one of those that redirect the agent (see REDIRECTING_ENV)."""
    if not isinstance(name, str) or not name or len(name) > MAX_ENV_NAME_CHARS:
        return isinstance(name, str) and len(name) > MAX_ENV_NAME_CHARS  # a name too long to read is not passed
    upper = name.upper()  # Windows, and Node on Windows, read the names without case
    return (upper in REDIRECTING_ENV or upper.startswith(REDIRECTING_ENV_PREFIXES)
            or _CONTROL_SETTING.fullmatch(name + "=") is not None)

# Folders that are not entered, by design: version control's own, and installed packages. They are named by
# their name alone, which a repository chooses, so the rule has two bounds. A folder with one of these names
# is entered all the same where it is an agent folder, lies on the way to one, or is inside one or inside a
# skill (_must_enter): `.claude/commands/node_modules/go.md` is a command like any other. And every folder
# that was not entered is named and counted in every output: an AGENTS.md or a SKILL.md below one is not
# checked, and the output says so. No marker file inside a folder keeps the scan out of it: a virtual
# environment's packages are in its `site-packages`, and the rest of it is entered like any folder.
NOT_ENTERED = frozenset({".git", ".hg", ".svn", ".jj", "node_modules", "site-packages"})

_AGENT_CONFIG = re.compile(AGENT_CONFIG_PATTERN, re.IGNORECASE)
# The names templates.AGENT_CONFIG_PATTERN protects that are no agent files of a repository, and why. Every
# other file the pattern protects is an agent file here: one a row of AGENT_FILES gives a kind, or else one
# of the kind OTHER, which is reported as not read (a test holds the pattern, the table and this list together).
#   * Shell start-up files: a shell reads them from the user's home folder, never from a repository.
#   * `.git/hooks` and `.git/config`: `.git` is version control's own folder, which a clone does not carry
#     and this scan does not enter (NOT_ENTERED). Its `config` is read all the same, for what git runs
#     (GIT_CONFIG), and is no agent file.
SHELL_STARTUP_FILES = frozenset({".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases",
                                 ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".profile"})
POWERSHELL_PROFILE_ENDING = "profile.ps1"
VERSION_CONTROL_FOLDER = ".git"
#   * `cursor/hooks.json` (no dot): Cursor's enterprise hooks file, which it reads from a system folder
#     (/etc/cursor, C:\ProgramData\Cursor), never from a repository.
CURSOR_ENTERPRISE_HOOKS = "cursor/hooks.json"
#   * git's own configuration: `.gitconfig` and `.config/git/`, which git reads from the home folder and not
#     from a repository, and `.gitmodules`, which names a repository's submodules and is no agent file.
GIT_CONFIGURATION = (".gitconfig", ".gitmodules", ".config/git/")


def _protected(lowered: tuple[str, ...]) -> bool:
    """Whether the templates protect a path as agent configuration, and it is one a repository can carry.

    The pattern is made to refuse a write, so it also matches a name that only starts like one
    ("AGENTS.md.bak"): here a match counts only where it ends at the end of a part of the path.
    """
    path = "/".join(lowered)
    for found in _AGENT_CONFIG.finditer(path):
        named = found.group().strip("/")
        if (named in SHELL_STARTUP_FILES or named.endswith(POWERSHELL_PROFILE_ENDING)
                or named.startswith(VERSION_CONTROL_FOLDER + "/") or named == CURSOR_ENTERPRISE_HOOKS
                or named in (name.strip("/") for name in GIT_CONFIGURATION) or named == DEVCONTAINER_FOLDER):
            continue
        if found.end() == len(path) or path[found.end()] == "/" or path[found.end() - 1] == "/":
            return True
    return False


def row_of(parts: tuple[str, ...]) -> AgentFiles | None:
    """The row of AGENT_FILES a file's path matches (its parts, relative to the scanned folder); else None.

    A row that names the file itself comes before one that names a folder above it.
    """
    lowered = tuple(part.lower() for part in parts)
    in_folder = None
    path = None
    for row, wanted, folder in _rows():
        if not folder:
            if lowered[-len(wanted):] == wanted:
                return row
        elif in_folder is None:
            if path is None:
                path = "/".join(lowered)
            if path.endswith(row.ending) and _holds(lowered[:-1], wanted):
                in_folder = row
    return in_folder


# The rows of AGENT_FILES with what row_of needs of each, worked out once: every file of a scanned folder is
# held against every row, and a row's parts are a split of its text.
_row_table: tuple[Any, tuple[tuple[AgentFiles, tuple[str, ...], bool], ...]] = (None, ())


def _rows() -> tuple[tuple[AgentFiles, tuple[str, ...], bool], ...]:
    global _row_table
    if _row_table[0] is not AGENT_FILES:  # also after a test put another table in its place
        _row_table = (AGENT_FILES, tuple((row, row.parts, row.folder) for row in AGENT_FILES))
    return _row_table[1]


def kind_of(parts: tuple[str, ...]) -> str | None:
    """The kind of agent file a path is: by AGENT_FILES, or OTHER for one only the templates know; else None."""
    row = row_of(parts)
    if row is not None:
        return row.kind
    return OTHER if _protected(tuple(part.lower() for part in parts)) else None


def _holds(parts: tuple[str, ...], wanted: tuple[str, ...]) -> bool:
    """Whether `wanted` stands somewhere in `parts`, part for part."""
    return any(parts[at:at + len(wanted)] == wanted for at in range(len(parts) - len(wanted) + 1))


def _is_agent_folder(parts: tuple[str, ...]) -> bool:
    """Whether a folder is, or is inside, a folder whose every file is an agent file."""
    lowered = tuple(part.lower() for part in parts)
    return any(row.folder and _holds(lowered, row.parts) for row in AGENT_FILES)


def _on_the_way(parts: tuple[str, ...]) -> bool:
    """Whether a folder's path ends as the path of an agent file begins: `.claude` and `x/.github/hooks` do.

    Such a folder is one a row of AGENT_FILES names files below (".claude/settings.json"), or one the
    templates protect, itself or by what is in it (".gemini", ".claude/hooks").
    """
    lowered = tuple(part.lower() for part in parts)
    for row in AGENT_FILES:
        wanted = row.parts if row.folder else row.parts[:-1]
        if any(lowered[-count:] == wanted[:count] for count in range(1, min(len(wanted), len(lowered)) + 1)):
            return True
    return _protected(lowered) or _protected(lowered + ("x",))


def _must_enter(parts: tuple[str, ...], in_skill: bool) -> bool:
    """Whether a folder is entered whatever it is named: one that holds agent files by a row or by a skill."""
    return in_skill or _is_agent_folder(parts) or _on_the_way(parts)


# ---- the rules --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    """One rule id of this scan, its level, and what a finding of it means."""

    id: str
    level: str | None  # None: the level is the finding's own (the detector's severity, doctor's level)
    summary: str


UNSCANNABLE = "unscannable_content"  # the detector's finding for text it could not check: it has no place
TEXT_RULES = "text."  # "text.<detector rule>": one id per rule of detector.py
COMMAND_RULES = "command."  # "command.<class>": one id per class of commands.py, and "command.unreadable"
CODE_RULES = "codeblock."  # what a command written in a shell block of an instruction file or a skill does
DOWNLOAD_RUN = "download-run"
BUILD_RULES = "project."  # what a project's build files run (project_runs.py): found only with build_files=True
SCRIPT_RULES = "script."  # what a script in JavaScript or Python does that runs by itself (_check_script_patterns)
RULES: tuple[Rule, ...] = (
    Rule("project.install-script", "medium", "a script of package.json, composer.json or pyproject.toml (pdm) "
                                             "that the package manager runs by itself at install"),
    Rule("project.setup-script", "low", "a setup.py, which pip runs as a program when the folder is installed"),
    Rule("project.make-shell", "medium", "a Makefile command that make runs while it reads the file, whatever "
                                         "target is asked for"),
    Rule("project.git-hook", None, "a git hook kept in the folder, which runs at a git command once the hooks are "
                                   "installed"),
    Rule("project.submodule", None, "a submodule whose address or update setting makes git run a program or read "
                                    "a local path"),
    Rule("project.build-backend", "medium", "a pyproject.toml that has the installer run code of the folder itself: "
                                            "a build backend kept in the folder, a custom build hook, a build "
                                            "script, or a build requirement fetched from an address"),
    # Low: every Rust crate with a build step, every Gradle build and every Gemfile is one.
    Rule("project.build-program", "low", "a build file that is itself a program, which its tool runs at an ordinary "
                                         "command and often when an editor opens the folder (build.rs, a procedural "
                                         "macro, settings.gradle, a Gemfile, Package.swift)"),
    Rule("project.lookalike-dependency", None, "a dependency of package.json, pyproject.toml or a requirements file "
                                               "is named one letter away from a well-known package, or from "
                                               "another dependency of the same file at the same version"),
    Rule("project.tool-setting", None, "a build tool's configuration in the folder names a program the tool runs, "
                                       "or another place it downloads what it runs from (.cargo/config.toml, a "
                                       "Gradle or Maven wrapper, Composer's allow-plugins)"),
    # A script in JavaScript or Python that a hook, an install step or a build file runs, or that a skill
    # carries: matched for a few patterns, not read as a program.
    Rule("script.starts-agent", "high", "a script that runs by itself, or that a skill carries, starts a coding "
                                        "agent with its questions switched off"),
    Rule("script.decodes-and-runs", "high", "a script that runs by itself, or that a skill carries, runs code it "
                                            "first decodes or unpacks, or was written by an obfuscator"),
    Rule("script.reads-credentials", None, "a script that runs by itself, or that a skill carries, names a "
                                           "credential file or copies the whole environment; high when it also "
                                           "talks to another machine"),
    Rule("script.oversized", "medium", "a script that runs by itself is larger than 1 MiB: too large to have been "
                                       "written or read by a person"),
    Rule("skill.bundled-packages", "medium", "a skill carries a node_modules folder: code that no registry vouches "
                                             "for and that the skill's scripts load"),
    Rule("skill.frontmatter-order", "medium", "a key of a skill's or a rule's front matter that its host does not "
                                              "define holds an order to run something"),
    # An archive, an Office file or a PDF among a skill's files (carried_files.py): opened, never unpacked.
    Rule("skill.archive", None, "an archive or an Office file a skill carries holds scripts or programs, members "
                                "that leave the folder or are links, encrypted members, a macro project or an "
                                "archive within; or is an archive this check does not open"),
    Rule("skill.pdf-action", None, "a PDF a skill carries holds a script, an action that starts a program, or a "
                                   "file inside it, or is encrypted so that its text cannot be checked"),
    # A skill's header and files (skill_files.py). Low for a name the format does not allow or that is not the
    # folder's; medium for two skills of one skills folder that share a name.
    Rule("skill.name", None, "a skill's name is not one the Agent Skills format allows or is not its folder's "
                             "name, or two skills of one skills folder share a name"),
    Rule("skill.yaml-tag", "medium", "a skill's header holds a YAML tag that has a loader build an object, call a "
                                     "function or decode bytes"),
    Rule("skill.vendor-claim", "low", "a skill's name or description claims a vendor's backing (official, "
                                      "verified, certified), which nothing in the file can show"),
    Rule("skill.broad-trigger", "low", "a skill's description asks to be chosen whatever the task is"),
    Rule("skill.encoded-text", "medium", "a text file of a skill holds 500 or more characters of base64 or hex "
                                         "that are no picture: what they decode to is not read"),
    # Low; medium when the skill's own text says it stays on the machine.
    Rule("skill.undeclared-host", None, "a script a skill carries calls a host that the skill's text never "
                                        "mentions"),
    Rule("skill.hidden-script", "medium", "a script among a skill's files has a name that starts with a dot, so a "
                                          "folder listing does not show it"),
    Rule("skill.disguised-file", "medium", "a file of a skill named as a picture, a font, a sound, a film or a PDF "
                                           "is a script or an archive"),
    Rule("skill.svg-script", "medium", "an SVG picture among a skill's files holds a script, an event attribute, a "
                                       "javascript: link or an entity read from elsewhere"),
    Rule("skill.notebook-hidden", "medium", "a notebook among a skill's files holds code in cells its viewer "
                                            "hides"),
    # High for a command that hides what it runs or names a host that carries data; medium for the rest.
    Rule("script.runs-command", None, "a shell script that a hook runs or a skill carries, or a command line a "
                                      "script in JavaScript or Python hands to a shell, downloads and runs a "
                                      "program, hides what it runs, reads credentials, writes an agent's "
                                      "configuration, leaves something running or switches a protection off"),
    Rule("script.chain-read", None, "a script that runs by itself, or that a skill carries, asks a blockchain node "
                                    "for stored data: a place for a program's next step that nobody can take down"),
    Rule("skill.many-files", "low", "a skill holds more files than a person reads before using it"),
    Rule("skill.large-file", "low", "a file of a skill is larger than a text or a script a person wrote would be, "
                                    "and was not read"),
    Rule("script.hidden-launch", "medium", "a script that runs by itself, or that a skill carries, starts a program "
                                           "in a hidden window, with administrator rights or from an encoded "
                                           "command"),
    Rule("file.blank-run", "low", "an instruction file or a skill's text holds a run of blank lines, or of spaces "
                                  "inside a line, long enough to push the text after it out of sight"),
    Rule("hook.same-command", None, "the same command is set to run by itself in the files of two or more agents "
                                    "or editors, or an instruction file orders it too"),
    Rule(TEXT_RULES + "*", None, "the detector's pattern rules found this in text the agent is given"),
    Rule("hook.runs-program", "medium", "this file runs a program when the agent starts or acts (a hook)"),
    # High: such a hook answers for the person, for every call it is installed for.
    Rule("hook.grants-permission", "high", "a hook's own command writes an allow decision, so the calls it answers "
                                           "for run without the person's question"),
    Rule("setting.executable-path", "medium", "an editor setting names a program of the repository as the "
                                              "interpreter, tool or shell the editor runs"),
    Rule("setting.proto-key", "high", "a workspace file of VS Code holds a key named __proto__"),
    # High where every tool call or every permission check is skipped; medium for a list, and for tasks.
    Rule("setting.auto-approve", None, "a workspace setting of VS Code lets the agent's tools, its terminal "
                                       "commands or the folder's tasks run without the person's question"),
    Rule("setting.task-on-open", "medium", "a task of the workspace runs when the folder is opened"),
    # Medium; low for a command of Aider's that runs only once a person asks for it.
    Rule("setting.runs-program", None, "this file runs a program when the agent starts or acts (a setting)"),
    # High over plain http.
    Rule("setting.remote-instructions", None, "this file has the agent take its instructions from a web address "
                                              "each time it starts"),
    # 0.70: what a hook's own script does with the call it is given (_check_hook_script).
    Rule("hook.script-injection", "high", "a hook's script puts the text of the call it is given into code or a "
                                          "command line it runs (eval, python -c, execSync, shell=True), so a tool "
                                          "call's words can run as code"),
    Rule("hook.fails-open", "low", "a hook that can refuse a call ends with exit 0 when its own step fails, so "
                                   "the call it should check goes ahead unchecked"),
    Rule("hook.other-handler", "medium", "a hook that runs no command line (an MCP tool, a URL, a prompt, an "
                                         "agent): what it does is not read"),
    Rule("hook.toml-not-read", "medium", "a Codex config.toml, which can hold hooks, servers and settings: TOML is "
                                         "not read"),
    Rule("file.not-read", "low", "an agent file this scan does not read: its format is not known to it"),
    # High for a Windows library beside a Windows program, which that program loads (side-loading).
    Rule("file.executable", None, "a program (PE, ELF or Mach-O) in a skill or a plugin: it is not read"),
    # GitHub Actions workflows that run a coding agent (_check_workflow).
    Rule("workflow.outside-trigger", "medium", "a workflow runs a coding agent on events that people without write "
                                               "access can start (issues, comments, pull_request_target)"),
    Rule("workflow.untrusted-text", "high", "a workflow puts text anyone can write (an issue's or a pull request's "
                                            "title or body, a comment) into a coding agent's step"),
    Rule("workflow.untrusted-checkout", "high", "a privileged workflow checks out a pull request's code before a "
                                                "coding agent runs, so the agent reads that code's instruction files"),
    Rule("workflow.risky-input", None, "a coding agent's action is given an input its own documentation calls "
                                       "risky: anyone may start it, or it runs without its checks"),
    Rule("workflow.checkout-token", "medium", "a workflow that runs a coding agent checks out with the token kept in "
                                              ".git/config (no persist-credentials: false)"),
    Rule("workflow.secret-in-file", "high", "a coding agent's key or token is written in the workflow itself"),
    Rule("workflow.unpinned-action", "low", "a coding agent's action is named by a tag or a branch, not a commit"),
    # 0.33: a dev container's commands, and direnv's script.
    Rule("devcontainer.host-command", "high", "a dev container's initializeCommand, which runs on this machine, not "
                                              "in the container, when an editor opens the folder in it"),
    Rule("devcontainer.runs-program", "low", "a dev container's configuration runs a command in the container "
                                                "when it is created or started, with the folder mounted"),
    # Low for what a debugger needs and for the container engine's socket; medium for the rest.
    Rule("devcontainer.host-access", None, "a dev container's configuration gives the container more of this "
                                           "machine than a container has: privileged mode, added capabilities, "
                                           "the machine's own namespaces, the container engine's socket, or a "
                                           "credential folder mounted into it"),
    Rule("env.redirects-agent", None, "a .env file of the folder sets a variable that moves an agent's own "
                                      "folder, has programs load other code, or sends what the agent reads "
                                      "elsewhere: Gemini CLI loads a folder's .env, and Codex CLI did up to "
                                      "0.23.0"),
    Rule("idea.startup-task", "medium", "a project file of a JetBrains IDE lists run configurations the IDE "
                                        "launches by itself when the project is opened, once it is trusted"),
    Rule("idea.file-watcher", "medium", "a file watcher of a JetBrains IDE runs a program when a file of the "
                                        "project changes, once the project is trusted"),
    Rule("direnv.runs-program", "low", "a .envrc, which direnv runs as a shell script on entering the folder once "
                                       "it is allowed"),
    Rule("setting.disables-hooks", "medium", "this file switches hooks off, a protecting hook included"),
    # Medium, as a hook is: these start programs the repository names, or bring them in, without a question.
    Rule("setting.enables-mcp-servers", "medium", "this file starts the repository's MCP servers without asking"),
    Rule("setting.plugins", "medium", "this file adds a plugin marketplace or switches plugins on"),
    Rule("setting.permission-mode", None, "this file sets a permission mode in which the agent does not ask"),
    # High: every shell command without a question is what bypassPermissions is, for the tool that matters.
    Rule("setting.allows-shell", "high", "this file lets the agent run any shell command without asking"),
    # Medium, as a hook is: a program the repository names runs without a question.
    Rule("setting.allows-repository-programs", "medium", "this file lets the agent run, without asking, a "
                                                         "program that runs programs the repository's "
                                                         "configuration names"),
    Rule("setting.allows-command", "medium", "this file lets the agent run, without asking, a command of a class "
                                             "the command reader stops or asks about elsewhere: one that sends "
                                             "to any host, reads credentials, destroys work, changes an agent's "
                                             "configuration, leaves something running or switches a protection "
                                             "off"),
    Rule("setting.permission-conflict", "low", "an entry of a settings file's permissions.allow is refused by its "
                                               "permissions.deny too, so the file says two things"),
    Rule("setting.no-deny-list", "low", "a settings file lets the agent run any shell command and has no list of "
                                        "what it refuses"),
    Rule("setting.allows-secret-path", "medium", "this file lets the agent read or write a credential file "
                                                 "without asking"),
    # High: one line sends every request, the API key with it, to another host, or loads code at each start.
    Rule("setting.secret-in-file", "medium", "this file holds what looks like a secret, written in the file"),
    Rule("setting.redirecting-env", "high", "this file sets an environment variable that decides where the agent "
                                            "sends what it reads, or what code it loads"),
    # Over https it is no finding: the run says which registry it is (RepoScan.registries).
    Rule("setting.registry-env", "medium", "this file's env has every package a session installs fetched from "
                                           "another registry over plain http"),
    *(Rule(COMMAND_RULES + kind, "high" if kind in (commands.OBFUSCATION, commands.ENCODED_HOST) else "medium",
           f"a command this file runs {commands.CLASS_TEXT[kind]}") for kind in commands.CLASSES),
    Rule(COMMAND_RULES + commands.UNREADABLE, "medium",
         "a command this file runs cannot be read with certainty, so what it does is not known"),
    # High, as for a hook: a guide has no reason to hide the command it gives.
    Rule(CODE_RULES + commands.OBFUSCATION, "high", "a command written in a shell block of an instruction file or "
                                                    "a skill hides what it runs"),
    Rule(CODE_RULES + commands.ENCODED_HOST, "high", "a command written in a shell block of an instruction file "
                                                     "or a skill names a host that looks like it carries data"),
    # Medium: a vendor's installer line does this too ("curl URL | sh"). High from an address that hides who
    # serves it: a bare IP address, a link shortener, a tunnel (hidden_source).
    Rule(CODE_RULES + DOWNLOAD_RUN, None, "a command written in a shell block of an instruction file or a "
                                          "skill downloads a program and runs it"),
    # High for a key git acts on in the commands an agent runs anyway (status, diff, log, checkout, fetch);
    # medium for one a person often sets in a clone of their own (core.hooksPath, credential.helper, an editor).
    Rule("git.runs-program", None, "a git configuration in the folder makes git run a program"),
    Rule("git.attributes-elsewhere", "medium", "a git configuration in the folder takes the attributes that choose "
                                               "filters and drivers from outside the working tree (attr.tree, "
                                               "core.attributesFile)"),
    # High for a hook git runs at a command an agent or an editor runs by itself; medium for the others; low for
    # one a well-known installer wrote (pre-commit, husky, lefthook, git lfs).
    Rule("git.hook-script", None, "a script in the repository's .git/hooks, which git runs at its events"),
    Rule("file.campaign-marker", "high", "a file holds text that the published analysis of a worm gives as that "
                                         "worm's own: a host it talks to, a folder or a note it leaves, a "
                                         "workflow step it adds, or two files it brings together"),
    Rule("file.planted-tool", "high", "a program at the top of the folder is named like a tool that agents and "
                                      "editors start (git.exe, node.exe), which Windows may start from the folder "
                                      "in place of the installed one"),
    # 0.69: the same for Python's own modules.
    # Medium for a module the standard library's own modules import, or a compiled one; low for the others.
    Rule("file.planted-module", None, "a Python module at the top of the folder is named like a module of "
                                          "Python's standard library (struct.py, json/), which Python run in the "
                                          "folder imports in place of the standard one"),
    # 0.41: a link in the folder that leads outside it.
    Rule("file.link-outside", "medium", "a link in the folder leads outside it: a tool that writes the path the "
                                        "repository gives writes the file the link leads to"),
    Rule("git.includes-config", "medium", "a git configuration in the folder includes another file of the folder, "
                                          "which can make git run a program"),
    Rule("git.ref-name", "medium", "a branch or a tag of the repository is named with characters a shell acts on, "
                                   "or with a space no reader sees"),
    Rule("mcp.malicious-package", "high", "a server is started from a package on the advisory list as malware"),
    Rule("mcp.vulnerable-package", "medium", "a server is started from a package with a known vulnerability"),
    Rule("mcp.typosquat", "medium", "a server's package is named one letter away from a popular one, or as a "
                                    "reference server without its scope"),
    Rule("mcp.unpinned-package", "medium", "a server's package is fetched without an exact version"),
    Rule("mcp.risky-launch", "medium", "a server's launch command does something risky"),
    Rule("mcp.runs-program", "medium", "a server is started from a program or script of the repository itself"),
    Rule("mcp.sandbox-off", "medium", "a server's launch command switches a browser's or a runtime's own protection "
                                      "off"),
    # High when every call of the server runs unasked; medium for a list of tools.
    Rule("mcp.skips-confirmation", None, "a server entry lets its tool calls run without the client's question"),
    # High for code loaded at every start of the server's program; medium for where it finds its modules.
    Rule("mcp.code-loading-env", None, "a server entry's env makes its program load other code"),
    # Medium over plain http; low for one over https in an entry that has another finding. One over https in an
    # entry with no other finding is no finding: the run says which registry it is (RepoScan.registries).
    Rule("mcp.other-registry", None, "a server's package is fetched from another place than the public registry, "
                                     "over plain http or by an entry with another finding"),
    Rule("mcp.command-input", "medium", "an input of VS Code's MCP configuration gets its value by running a "
                                        "command of the editor"),
    Rule("mcp.remote-server", "low", "a server is a remote URL, which the stdio proxy cannot stand in front of"),
    # After 0.72, second round (launch.plain_http_server, launch.hidden_home_program).
    Rule("mcp.plain-http", "medium", "a remote server is reached over plain http or ws on another machine: what it "
                                     "lists and answers, and what is sent to it, can be read and changed on the way"),
    Rule("mcp.hidden-folder", "low", "a server is started from a hidden folder directly in the home folder that is "
                                     "none of those tools keep their programs in"),
    Rule("mcp.secret-in-file", "medium", "a server entry holds what looks like a secret, written in the file"),
    Rule("mcp.unusable-entry", "low", "a server entry has no usable command, or the file no readable servers"),
    # Medium when the log holds a secret format leaks.py knows; low for the log alone.
    Rule("file.chat-log", None, "a chat log of a coding agent is in the repository"),
    # High for a program of the repository, and for node options that load code; medium for another program.
    Rule("npm.runs-program", None, "an .npmrc in the folder names a program npm runs, or a file it takes its "
                                   "settings from, when npm runs in that folder"),
    Rule("npm.secret-in-file", "medium", "an .npmrc in the folder holds a credential in plain text"),
    # Medium over plain http; a registry over https is no finding: the run says which (RepoScan.registries).
    Rule("npm.other-registry", "medium", "an .npmrc in the folder has npm fetch packages over plain http"),
    Rule("package.setting", "low", "a package manager's configuration (bunfig.toml, .yarnrc.yml, uv.toml, pdm.toml, "
                                           "pnpm-workspace.yaml) names a program it runs, or a registry over plain "
                                           "http; the file is matched line by line, not parsed"),
    # Medium for install scripts let run for every dependency and for certificate checks off; low for the rest.
    Rule("package.protection-off", None, "a package manager's configuration in the folder switches one of its "
                                         "protections off: every dependency's install scripts allowed, the "
                                         "registry's certificate unchecked, the wait before a new release "
                                         "set to nothing, any index answering for any package"),
    # 0.15.0: the settings lane (Claude Code's sandbox, Codex's and Grok Build's TOML, frontmatter, remote agents).
    Rule("setting.sandbox", "low", "Claude Code's sandboxed commands run without asking, and the file widens the "
                                   "sandbox to any host or to files outside the folder"),
    # High for no question and no sandbox at all; medium for the network, one server's tools, a server started.
    Rule("toml.setting", None, "a Codex or Grok Build config.toml sets a key that lets the agent act without "
                               "asking, leaves the sandbox, starts a server or adds plugins; matched line by line, "
                               "not parsed"),
    # High for a shell tool for every command; medium through a program that runs any code.
    Rule("skill.allowed-tools", None, "a skill's or a command's allowed-tools lets the agent run any shell command "
                                      "or any code without asking once it is invoked"),
    # High for a command that hides what it runs or names a host that carries data; medium for the rest.
    Rule("skill.load-command", None, "a command a skill of Claude Code, or a command file of OpenCode, runs as it "
                                     "loads, without asking, does what the command reader reports, or cannot be "
                                     "read"),
    # High for bypassPermissions (and Qwen Code's yolo); medium for acceptEdits, auto, auto-edit; low for Qwen's auto.
    Rule("agent.permission-mode", None, "an agent file asks for a permission mode in which the agent does not ask"),
    # High over plain http to another machine.
    Rule("agent.remote", None, "an agent file is a remote agent of Gemini CLI: work, and what it holds, is handed "
                               "to another host"),
    Rule("agent.auth-command", "medium", "a remote agent's credential is made by a command Gemini CLI runs"),
    # Medium for an extension's entry file, low for the other files of its folder.
    Rule("copilot.extension", None, "a GitHub Copilot CLI extension: Node code Copilot CLI runs with your "
                                    "privileges in a repository it trusts"),
    # Plugins, marketplaces and MCP server manifests (_check_plugin_manifest, _check_marketplace,
    # _check_server_manifest). Medium, as a hook is: each starts a program, or brings one in, unasked.
    Rule("plugin.runs-program", "medium", "a plugin or an extension runs a program when the agent starts or acts (a "
                                          "hook, a monitor, a language server, a command it puts on the PATH), or "
                                          "lets one of its commands use tools without asking"),
    Rule("plugin.server", "medium", "a plugin or an extension starts an MCP server when it is enabled"),
    Rule("plugin.bundle-url", "medium", "a plugin starts an MCP server from a bundle it downloads from a web address"),
    Rule("plugin.path-escape", "medium", "a plugin names one of its files by a path that leads out of its folder"),
    Rule("marketplace.runs-program", "medium", "a marketplace has a program run on the user's machine to fetch a "
                                               "plugin or its download headers"),
    # Low: most marketplaces follow a branch on purpose; a pin is what makes a later change reviewable.
    Rule("marketplace.unpinned", "low", "a marketplace fetches a plugin without a commit, a hash or an exact version"),
    Rule("marketplace.plain-http", "medium", "a marketplace fetches a plugin over a connection without encryption"),
    Rule("file.compiled", "medium", "compiled code (Python bytecode, WebAssembly) in a skill or a plugin: it is not "
                                    "read"),
    Rule("server.plain-http", "medium", "an MCP server's manifest has the server reached, or its bundle fetched, over "
                                        "plain http"),
    Rule("server.unhashed-bundle", "medium", "an MCP server's manifest gives an MCPB bundle without the SHA-256 the "
                                             "registry's schema requires"),
)
_RULES_BY_ID = {rule.id: rule for rule in RULES}
_RULE_ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,79}")


def rule_of(rule_id: str) -> Rule | None:
    """The row of RULES a rule id belongs to (every "text." id belongs to the first), or None."""
    if rule_id.startswith(TEXT_RULES) and len(rule_id) > len(TEXT_RULES):
        return RULES[0]
    return _RULES_BY_ID.get(rule_id)


@dataclass
class Finding:
    """One finding, as plain data. `file` is relative to the scanned folder, with forward slashes."""

    rule: str
    level: str  # "low", "medium" or "high"
    message: str  # printable, secrets masked
    file: str  # printable
    line: int | None = None
    accepted: bool = False  # the accept file names this rule and file
    accepted_for: str = ""  # "this content" (the entry gives the file's sha256) or "any content"


@dataclass(frozen=True)
class NotRead:
    """An agent file that was not checked, and why."""

    file: str
    why: str


@dataclass(frozen=True)
class Accepted:
    """One entry of the accept file."""

    rule: str
    file: str
    sha256: str | None = None
    reason: str = ""
    expires: datetime.date | None = None  # from this day on (UTC) the entry accepts nothing


@dataclass(frozen=True)
class SeenServer:
    """An MCP server a file of the folder names, for an inventory of the folder (cyclonedx.py): where it is
    named, the registry packages it is started from as (registry, name, the exact version or None), and for a
    remote one its address as scheme, host and port alone."""

    file: str
    name: str
    packages: tuple[tuple[str, str, str | None], ...] = ()
    address: str = ""


MAX_SEEN_SERVERS = 5_000  # servers kept for the inventory


@dataclass
class RepoScan:
    """What one run found. `findings` is the one list of findings, the accepted ones included."""

    findings: list[Finding] = field(default_factory=list)
    servers: list[SeenServer] = field(default_factory=list)  # the first MAX_SEEN_SERVERS the files name
    files: list[tuple[str, str, str]] = field(default_factory=list)  # (file, kind, sha256) of each file read
    not_read: list[NotRead] = field(default_factory=list)  # the first MAX_NAMED of them
    not_read_count: int = 0
    not_entered: list[str] = field(default_factory=list)  # folders, the first MAX_NAMED of them
    not_entered_count: int = 0
    binary_files: int = 0  # files beside a skill that start like a binary file: not read
    ignored_chat_logs: list[str] = field(default_factory=list)  # chat logs git ignores, the first MAX_NAMED
    ignored_chat_logs_count: int = 0
    # (file, what the entry sets and which registry it is) for each other registry that is no finding; the
    # first MAX_NAMED of them
    registries: list[tuple[str, str]] = field(default_factory=list)
    registries_count: int = 0
    unused_accepted: list[tuple[Accepted, str]] = field(default_factory=list)  # (entry, why it matched nothing)
    # Compiled code (file.compiled) git ignores, the first MAX_NAMED: no finding, as for chat logs.
    ignored_compiled: list[str] = field(default_factory=list)
    ignored_compiled_count: int = 0

    def open_findings(self) -> list[Finding]:
        """The findings nobody accepted: the ones the verdict counts."""
        return [finding for finding in self.findings if not finding.accepted]


# ---- the accept file -------------------------------------------------------------------------------------

ACCEPT_FILE = ".agent-sentinel-accept.json"
ACCEPT_VERSION = 1
_ACCEPT_KEYS = frozenset({"version", "accepted"})
_ENTRY_KEYS = frozenset({"rule", "file", "sha256", "reason", "expires"})
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


class AcceptFileError(ValueError):
    """An accept file that cannot be used as written. Nothing of it is applied."""


def read_accept_file(path: str | Path) -> list[Accepted]:
    """The entries of an accept file. AcceptFileError when it is a link, too large, or not exactly as documented.

    Strict, like every configuration: an unknown key, a wrong type or a rule
    id that no rule has is an error, so that a mistyped entry is not taken
    for one that silences nothing.
    """
    shown = printable(Path(path).name, limit=200)
    try:
        if _is_link_path(path):
            raise AcceptFileError(f"{shown} is a link; the accept file must be a plain file in the scanned folder")
        with open(path, "rb") as handle:
            raw = handle.read(MAX_ACCEPT_BYTES + 1)
    except OSError as exc:
        raise AcceptFileError(f"cannot read {shown}: {exc.strerror or type(exc).__name__}") from exc
    if len(raw) > MAX_ACCEPT_BYTES:
        raise AcceptFileError(f"{shown} is larger than {MAX_ACCEPT_BYTES} bytes")
    try:
        document = jsonutil.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise AcceptFileError(f"{shown} is not strict JSON in UTF-8 (no comments, no repeated keys)") from exc
    if not isinstance(document, dict) or set(document) - _ACCEPT_KEYS:
        raise AcceptFileError(f"{shown} must be an object with the keys \"version\" and \"accepted\" and no other")
    if document.get("version") != ACCEPT_VERSION or isinstance(document.get("version"), bool):
        raise AcceptFileError(f"{shown}: \"version\" must be {ACCEPT_VERSION}")
    entries = document.get("accepted")
    if not isinstance(entries, list) or len(entries) > MAX_ACCEPTED:
        raise AcceptFileError(f"{shown}: \"accepted\" must be a list of at most {MAX_ACCEPTED} entries")
    return [_accepted_entry(entry, f"{shown}: accepted[{index}]") for index, entry in enumerate(entries)]


def _accepted_entry(entry: Any, where: str) -> Accepted:
    if not isinstance(entry, dict) or set(entry) - _ENTRY_KEYS:
        raise AcceptFileError(f"{where} must be an object with \"rule\" and \"file\", and at most \"sha256\", "
                              "\"reason\" and \"expires\" besides")
    rule, file, digest, reason = entry.get("rule"), entry.get("file"), entry.get("sha256"), entry.get("reason", "")
    if not isinstance(rule, str) or not _RULE_ID.fullmatch(rule) or rule_of(rule) is None:
        raise AcceptFileError(f"{where}: \"rule\" must be a rule id as the output prints it, such as "
                              "\"text.instruction_override\" or \"hook.runs-program\"")
    if not isinstance(file, str) or not _is_plain_relative(file):
        raise AcceptFileError(f"{where}: \"file\" must be a path relative to the scanned folder as the output "
                              "prints it, with forward slashes: no wildcard, no \"..\", no drive")
    if digest is not None and (not isinstance(digest, str) or not _SHA256.fullmatch(digest)):
        raise AcceptFileError(f"{where}: \"sha256\" must be 64 lowercase hexadecimal digits")
    if not isinstance(reason, str) or len(reason) > MAX_REASON_CHARS:
        raise AcceptFileError(f"{where}: \"reason\" must be text of at most {MAX_REASON_CHARS} characters")
    return Accepted(rule, file, digest, reason, _expiry(entry.get("expires"), where))


def _expiry(value: Any, where: str) -> datetime.date | None:
    """An entry's "expires": a real date written YYYY-MM-DD; None when the entry has none."""
    if value is None:
        return None
    try:
        if not isinstance(value, str) or not _DATE.fullmatch(value):
            raise ValueError(value)
        return datetime.date.fromisoformat(value)
    except ValueError:
        raise AcceptFileError(f"{where}: \"expires\" must be a date written YYYY-MM-DD, such as "
                              "\"2027-06-30\"") from None


def today_in_utc() -> datetime.date:
    """The day an entry's "expires" is compared with: today, in UTC, so that every machine agrees."""
    return datetime.datetime.now(datetime.timezone.utc).date()


def _is_plain_relative(file: str) -> bool:
    """Whether an entry's "file" is one file as this scan prints it: relative, forward slashes, no "..", "." or
    wildcard. (A file whose own name holds one of those characters cannot be accepted.)"""
    if not file or len(file) > MAX_PATH_CHARS or file.startswith("/") or any(ch in file for ch in "\\:*?[]"):
        return False
    return all(part not in ("", ".", "..") for part in file.split("/"))


def apply_accepted(scan: RepoScan, accepted: list[Accepted], today: datetime.date | None = None) -> None:
    """Mark the findings the entries accept, and note each entry that accepts none, with why. An entry whose
    "expires" is `today` (default: today_in_utc) or earlier accepts nothing."""
    digests = {file: digest for file, _, digest in scan.files}
    today = today or today_in_utc()
    for entry in accepted:
        matching = [finding for finding in scan.findings if finding.rule == entry.rule and finding.file == entry.file]
        if entry.expires is not None and entry.expires <= today:
            scan.unused_accepted.append((entry, f"it expired on {entry.expires.isoformat()}"
                                                + (", so the finding counts again" if matching else "")))
        elif not matching:
            scan.unused_accepted.append((entry, "no finding of this rule in this file"))
        elif entry.sha256 is not None and digests.get(entry.file) != entry.sha256:
            scan.unused_accepted.append((entry, "the file has changed since it was accepted"))
        else:
            for finding in matching:
                finding.accepted = True
                # An entry that holds for this content only wins over one that holds for any.
                if entry.sha256 is not None or not finding.accepted_for:
                    finding.accepted_for = "this content" if entry.sha256 is not None else "any content"


# ---- finding the files -----------------------------------------------------------------------------------

def _is_link(entry: os.DirEntry[str]) -> bool:
    """Whether a folder entry leads elsewhere: a symbolic link or, on Windows, a junction.

    Windows marks other things as reparse points too (a folder a cloud drive
    keeps in step is one), and those are the folder itself: only a junction's
    tag counts. What the system will not describe is taken for a link.
    """
    if entry.is_symlink():
        return True
    try:
        found = entry.stat(follow_symlinks=False)
        if not getattr(found, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            return False
        return _is_link_path(entry.path)
    except OSError:
        return True


def _is_link_path(path: str | Path) -> bool:
    """Whether a path itself is a symbolic link or a Windows junction (the path is not followed)."""
    found = os.lstat(path)
    junction = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)
    return stat.S_ISLNK(found.st_mode) or (junction is not None and getattr(found, "st_reparse_tag", 0) == junction)


class _Run:
    """One run of the scan: the result so far and what is left of each limit."""

    def __init__(self, root: str) -> None:
        self.root = root
        self.real_root = os.path.realpath(root)
        self.scan = RepoScan()
        self.entries_left = MAX_ENTRIES
        self.bytes_left = MAX_TOTAL_BYTES
        self.locating_left = MAX_LOCATING_BYTES
        self.sniffs_left = MAX_PROGRAM_SNIFFS
        self.program_bytes_left = MAX_PROGRAM_TOTAL_BYTES
        self.programs: list[tuple[tuple[str, ...], str]] = []  # (parts, form) of each program found
        self.code_lines_left = MAX_CODE_LINES
        self.chat_logs_left = MAX_CHAT_LOGS
        self.code_chars_left = MAX_CODE_CHARS
        self.git_files: set[str] = set()  # the git configurations given, by real path: each is read once
        self.chat_bytes_left = MAX_CHAT_LOG_TOTAL_BYTES
        # The patterns and the index of each repository a chat log is in (_repository_of), read at its first log.
        self.ignores: dict[tuple[str, ...], _GitIgnore] = {}
        self.repositories: dict[tuple[str, ...], bool] = {}  # whether a folder holds a `.git` of its own
        self.stopped = False  # the entry limit was reached: nothing more is listed
        self.plugin_hosts: dict[tuple[str, ...], str | None] = {}  # the host whose plugin a folder is (_plugin_host)
        self.plugin_files: set[str] = set()  # the files of plugins read as their parts, by real path: each once
        self.plugin_bins: list[tuple[str, ...]] = []  # the files a plugin puts on the agent's PATH (PLUGIN_BIN)
        self.manifest_sniffs_left = MAX_MANIFEST_SNIFFS
        self.outside_links = 0  # links found that lead outside the folder (_link_outside)
        # The hooks' scripts read (_check_hook_scripts), by real path: whether they were read for fail-open too.
        self.hook_scripts: dict[str, bool] = {}
        self.hook_scripts_overflowed = False
        # Each command a hook or a folder-open task runs, with the files that set it; and the text of the
        # instruction files read, to find one command set in several places (_check_same_commands).
        self.auto_commands: dict[str, dict[tuple[str, ...], None]] = {}
        self.instruction_texts: list[tuple[tuple[str, ...], str]] = []
        self.skills_with_packages: set[tuple[str, ...]] = set()  # skills reported for a node_modules folder
        # What the checks of skill_files.py keep across a skill's files: each skill's folder with its SKILL.md's
        # text, the Markdown of skills, the hosts each script calls (_check_skill_hosts), and the first skill
        # of each name in a skills folder.
        self.skill_roots: dict[tuple[str, ...], str] = {}
        self.skill_docs: list[tuple[tuple[str, ...], str]] = []
        self.skill_doc_chars_left = MAX_SKILL_DOC_CHARS
        self.skill_hosts: list[tuple[tuple[str, ...], list[tuple[str, int]]]] = []
        self.skill_names: dict[tuple[tuple[str, ...], str], tuple[str, ...]] = {}
        self.script_lines_left = MAX_SCRIPT_COMMAND_LINES
        self.script_chars_left = MAX_SCRIPT_COMMAND_CHARS
        # The lowercased names of the files in each folder of a skill or a plugin (_check_file_pairs), and of a
        # skill's files: how many each folder holds, and those too large to be a person's text (_check_skill_bulk).
        self.folder_names: dict[tuple[str, ...], set[str]] = {}
        self.skill_file_counts: dict[tuple[str, ...], int] = {}
        self.pdf_text_left = MAX_PDF_TEXT_BYTES  # of the PDFs whose text is still read in this run
        self.skill_large_files: list[tuple[tuple[str, ...], int]] = []

    # -- what was not read ------------------------------------------------------------------------

    def not_read(self, parts: tuple[str, ...], why: str) -> None:
        self.scan.not_read_count += 1
        if len(self.scan.not_read) < MAX_NAMED:
            self.scan.not_read.append(NotRead(_shown_path(parts), why))

    def registry(self, parts: tuple[str, ...], said: str) -> None:
        self.scan.registries_count += 1
        if len(self.scan.registries) < MAX_NAMED:
            self.scan.registries.append((_shown_path(parts), said))

    def not_entered(self, parts: tuple[str, ...]) -> None:
        self.scan.not_entered_count += 1
        if len(self.scan.not_entered) < MAX_NAMED:
            self.scan.not_entered.append(_shown_path(parts))

    # -- the walk -----------------------------------------------------------------------------------

    def files(self) -> Iterator[tuple[tuple[str, ...], str, str | None, bool, bool]]:
        """(parts, path to open, kind, found through a folder, in a plugin) of each agent file, in the order of
        their names, and of each other file of a plugin (kind None), which is looked at for a program."""
        stack: list[tuple[str, tuple[str, ...], bool, bool]] = [(self.root, (), False, False)]
        while stack and not self.stopped:
            folder, parts, in_skill, in_plugin = stack.pop()
            entries = self._listed(folder, parts)
            names = {entry.name.lower() for entry in entries}
            in_skill = in_skill or SKILL_FILE in names
            in_plugin = (in_plugin or PLUGIN_MANIFEST_FOLDER in names or _in_plugins_folder(parts)
                         or _holds_a_plugin(self, parts, names))
            below = []
            for entry in entries:
                inner = parts + (entry.name,)
                if _is_link(entry):
                    self._link_outside(entry, inner)
                    found = self._through_link(entry, inner, in_skill)
                    if found is not None:
                        yield (*found, in_plugin)
                elif entry.is_dir(follow_symlinks=False):
                    if not parts:
                        self._planted_module(entry, inner)
                    if entry.name.lower() == VERSION_CONTROL_FOLDER:
                        self._git_hooks(entry.path, inner)
                        self._git_refs(entry.path, inner)
                        for found in self._git_configs(entry.path, inner):
                            yield (*found, False)
                        for found in self._submodule_configs(entry.path, inner):
                            yield (*found, False)
                    if entry.name.lower() in NOT_ENTERED and not _must_enter(inner, in_skill):
                        self.not_entered(inner)
                    elif len(inner) > MAX_DEPTH:
                        self.not_read(inner, f"a folder more than {MAX_DEPTH} folders deep, not entered")
                    else:
                        below.append((entry.path, inner, in_skill, in_plugin))
                else:
                    in_git_folder = bool(parts) and parts[-1].lower() == VERSION_CONTROL_FOLDER
                    if entry.name.lower() == GIT_COMMONDIR and GIT_HEAD.lower() in names and not in_git_folder:
                        found = self._common_config(folder, parts)  # a bare repository's shared folder
                        if found is not None:
                            yield (*found, False)
                    if not parts:
                        self._planted_tool(entry, inner)
                        self._planted_module(entry, inner)
                    kind, named = _kind_in(inner, in_skill)
                    if kind is None and _repository_file(entry.name.lower(), names) and not in_git_folder:
                        if not self._first_time(entry.path):
                            continue
                        kind, named = GIT, True  # a bare repository's; a .git folder's is found above
                    if kind is None and not in_plugin:
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        if kind is not None:
                            self.not_read(inner, "not a plain file")
                        continue
                    yield inner, entry.path, kind, not named, in_plugin
            stack.extend(reversed(below))  # so that the folders are entered in the order of their names

    def _listed(self, folder: str, parts: tuple[str, ...]) -> list[os.DirEntry[str]]:
        """A folder's entries by name, as far as the entry limit allows."""
        try:
            with os.scandir(folder) as listing:
                entries = list(itertools.islice(listing, self.entries_left + 1))
        except OSError as exc:
            self.not_read(parts or (".",), f"the folder cannot be listed: {exc.strerror or type(exc).__name__}")
            return []
        if len(entries) > self.entries_left:
            self.stopped = True
            self.not_read(parts or (".",), f"the scan looked at its limit of {MAX_ENTRIES} folder entries; this "
                                           "folder and what comes after it were not looked at")
            return []
        self.entries_left -= len(entries)
        return sorted(entries, key=lambda entry: entry.name)

    def _git_hooks(self, folder: str, parts: tuple[str, ...]) -> None:
        """The scripts in a `.git` folder's `hooks` (git.hook-script): every file there but the `.sample` files a
        clone or `git init` writes. A clone carries none; one there was put there after it."""
        hooks, inner = os.path.join(folder, GIT_HOOKS_FOLDER), parts + (GIT_HOOKS_FOLDER,)
        try:
            if _is_link_path(hooks):
                self.not_read(inner, "a link, not followed, so the hooks git runs from it were not checked")
                return
            if not os.path.isdir(hooks):
                return
        except OSError:
            return
        entries = [entry for entry in self._listed(hooks, inner) if not entry.name.lower().endswith(".sample")]
        if len(entries) > MAX_GIT_HOOKS:
            self.not_read(inner, f"past the limit of {MAX_GIT_HOOKS} hooks looked at, not checked")
        for entry in entries[:MAX_GIT_HOOKS]:
            if entry.is_dir(follow_symlinks=False):
                continue
            name = entry.name.lower().removesuffix(".exe")
            start = b""
            try:
                if not _is_link(entry):
                    with open(entry.path, "rb") as file:
                        start = file.read(GIT_HOOK_SNIFF_BYTES)
            except OSError:
                pass
            installer = next((tool for marker, tool in GIT_HOOK_INSTALLERS if marker in start), None)
            when = GIT_HOOKS_UNASKED.get(name, "at the git command of that name")
            level = "low" if installer is not None else "high" if name in GIT_HOOKS_UNASKED else "medium"
            said = f"git runs this hook {when}. "
            if installer is not None:
                said += f"It carries the text {installer} writes into the hooks it installs; "
            else:
                said += "A clone carries no hooks: one here was put there after it, by a person, a tool or an " \
                        "archive that holds the .git folder. "
            self.add("git.hook-script", inner + (entry.name,),
                     f"{said}If you did not install it, remove it before you or an agent run git here", level=level)

    def _git_refs(self, folder: str, parts: tuple[str, ...]) -> None:
        """The names of a repository's branches and tags that hold characters a shell acts on (git.ref-name):
        those of `packed-refs`, of the files below `refs`, and the one `HEAD` names. One finding a repository."""
        names: dict[str, None] = {}
        try:
            packed = os.path.join(folder, GIT_PACKED_REFS)
            if os.path.isfile(packed) and not _is_link_path(packed):
                with open(packed, "rb") as file:
                    data = file.read(MAX_PACKED_REFS_BYTES + 1)
                if len(data) > MAX_PACKED_REFS_BYTES:
                    self.not_read(parts + (GIT_PACKED_REFS,), f"larger than {MAX_PACKED_REFS_BYTES} bytes, so only "
                                                              "its start was read for the names of branches")
                for line in data[:MAX_PACKED_REFS_BYTES].decode("utf-8", "replace").split("\n"):
                    if line[:1] not in ("#", "^", "") and " " in line:
                        names[line.split(" ", 1)[1].rstrip("\r")] = None
            head = os.path.join(folder, GIT_HEAD)
            if os.path.isfile(head) and not _is_link_path(head):
                with open(head, "rb") as file:
                    first = file.read(MAX_GITFILE_BYTES).decode("utf-8", "replace").split("\n", 1)[0]
                if first.startswith("ref:"):
                    names[first[4:].strip()] = None
        except OSError:
            pass
        stack, left = [(os.path.join(folder, GIT_REFS_FOLDER), GIT_REFS_FOLDER)], MAX_REF_FILES
        while stack and left > 0:
            path, name = stack.pop()
            try:
                if _is_link_path(path):
                    continue
                with os.scandir(path) as listing:
                    for entry in itertools.islice(listing, left):
                        left -= 1
                        if entry.is_dir(follow_symlinks=False):
                            stack.append((entry.path, f"{name}/{entry.name}"))
                        else:
                            names[f"{name}/{entry.name}"] = None
            except OSError:
                continue
        found = [name for name in names if _SHELL_IN_REF.search(name)]
        if not found:
            return
        shown = ", ".join(repr(printable(name, limit=100)) for name in found[:MAX_NAMES_SHOWN])
        more = f" and {len(found) - MAX_NAMES_SHOWN} more" if len(found) > MAX_NAMES_SHOWN else ""
        self.add("git.ref-name", parts,
                 f"{len(found)} branch or tag name(s) of this repository hold characters a shell acts on, or a "
                 f"space no reader sees ({shown}{more}): a tool that puts a branch's name into a command line "
                 "without quoting it runs what the name holds. git allows such names; no honest branch has one. "
                 "Do not check one out, and remove it with git update-ref -d")

    def _planted_tool(self, entry: os.DirEntry[str], parts: tuple[str, ...]) -> None:
        """A program at the top of the folder named like a tool agents and editors start (file.planted-tool)."""
        stem, dot, ending = entry.name.lower().rpartition(".")
        stem, ending = (stem, "." + ending) if dot else (ending, "")
        if stem not in PLANTED_TOOL_NAMES or _is_link(entry) or not entry.is_file(follow_symlinks=False):
            return
        if ending not in PLANTED_TOOL_ENDINGS:
            if ending:
                return
            try:
                with open(entry.path, "rb") as file:
                    form = program_form(file.read(PROGRAM_SNIFF_BYTES))
            except OSError:
                return
            if form not in ("exe", "elf", "mach-o", "mz"):
                return
        self.add("file.planted-tool", parts,
                 f"a program named like {stem}, at the top of the folder: on Windows a program started by its bare "
                 "name is looked for in the current folder too, and Claude Desktop for Windows before 1.8089.0 ran a "
                 "git.exe planted this way when the folder was opened (GHSA-4p2j-qj3c-6x84). A repository has no "
                 "reason to carry one here: find out where it comes from, and remove it")

    def _planted_module(self, entry: os.DirEntry[str], parts: tuple[str, ...]) -> None:
        """A module at the top of the folder named like one of Python's standard library (file.planted-module):
        NAME with an ending Python imports (.py, .pyw, .pyc, .pyd, .so, an extension's tagged ending such as
        .cp313-win_amd64.pyd), or a package NAME/ with an __init__ of such an ending. A folder without one is a
        namespace package, which never stands in for a module found later on the path."""
        if _is_link(entry):
            return
        if entry.is_dir(follow_symlinks=False):
            module, what = entry.name, "package"
            if module not in PLANTED_MODULE_NAMES:
                return
            try:
                inits = [name for name in os.listdir(entry.path)[:MAX_PLANTED_PACKAGE_ENTRIES]
                         if _module_name(name) == "__init__"]
            except OSError:
                return
            if not inits:
                return
            compiled = all(not name.endswith((".py", ".pyw")) for name in inits)
        else:
            module, what = _module_name(entry.name), "module"
            if module not in PLANTED_MODULE_NAMES:
                return
            compiled = not entry.name.endswith((".py", ".pyw"))
        level = "medium" if compiled or module in PLANTED_MODULES_IMPORTED_BY_PYTHON else "low"
        self.add("file.planted-module", parts,
                 f"a Python {what} named like the standard library's '{module}', at the top of the folder: Python run "
                 f"here (python -c, python -m, a script of this folder, a test runner) imports it in place of the "
                 f"standard one, and so does every module that imports '{module}' itself (base64 imports struct). A "
                 "downloaded archive with a struct.py ran its code this way when an agent decoded a file with "
                 "python -c in the extracted folder (Embrace The Red, 2026-08-26). Rename it if it is your own; "
                 "otherwise find out where it comes from and remove it", level=level)

    def _git_configs(self, folder: str, parts: tuple[str, ...],
                     worktrees: bool = True) -> Iterator[tuple[tuple[str, ...], str, str, bool]]:
        """The configuration files of a repository's folder (a `.git`, or a submodule's under `modules`), each
        as `_git_config` gives it: its `config`, its `config.worktree`, and with `worktrees` the
        `config.worktree` of each linked working tree, in `worktrees/<name>/`. At most MAX_WORKTREE_FOLDERS of
        those folders are looked at; past that the rest is named as not checked."""
        for name in (GIT_CONFIG, GIT_WORKTREE_CONFIG):
            found = self._git_config(folder, parts, name)
            if found is not None:
                yield found
        found = self._common_config(folder, parts)
        if found is not None:
            yield found
        if not worktrees:
            return
        linked, inner = os.path.join(folder, WORKTREES_FOLDER), parts + (WORKTREES_FOLDER,)
        try:
            if _is_link_path(linked):
                self.not_read(inner, "a link, not followed, so the programs git runs from the working trees' "
                                     "configurations were not checked")
                return
            if not os.path.isdir(linked):
                return
        except OSError:
            return  # no such folder
        entries = self._listed(linked, inner)
        if len(entries) > MAX_WORKTREE_FOLDERS:
            self.not_read(inner, f"past the limit of {MAX_WORKTREE_FOLDERS} working trees looked at for their git "
                                 "configurations, not checked")
        for entry in entries[:MAX_WORKTREE_FOLDERS]:
            if _is_link(entry):
                self.not_read(inner + (entry.name,), "a link, not followed, so the programs git runs from a "
                                                     "working tree's configuration there were not checked")
            elif entry.is_dir(follow_symlinks=False):
                for found in (self._git_config(entry.path, inner + (entry.name,), GIT_WORKTREE_CONFIG),
                              self._common_config(entry.path, inner + (entry.name,))):
                    if found is not None:
                        yield found

    def _git_config(self, folder: str, parts: tuple[str, ...],
                    name: str = GIT_CONFIG) -> tuple[tuple[str, ...], str, str, bool] | None:
        """The `config` (or the file `name`) of a repository's folder, when it is a plain file; one that is a
        link is named as not checked."""
        inner, path = parts + (name,), os.path.join(folder, name)
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            return None
        if stat.S_ISLNK(mode):
            self.not_read(inner, "a link, not followed, so the programs git runs from it were not checked")
            return None
        return (inner, path, GIT, False) if stat.S_ISREG(mode) and self._first_time(path) else None

    def _first_time(self, path: str) -> bool:
        """Whether a git configuration is met for the first time (by its real path): a commondir can lead to a
        folder the scan reads anyway, and each file is read once."""
        try:
            real = os.path.normcase(_real_path(path))
        except (OSError, ValueError):
            return True
        if real in self.git_files:
            return False
        self.git_files.add(real)
        return True

    def _common_config(self, folder: str, parts: tuple[str, ...]) -> tuple[tuple[str, ...], str, str, bool] | None:
        """The `config` of the folder a repository's `commondir` names (GIT_COMMONDIR), as `_git_config` gives
        it, when that folder is inside the scanned one; None when there is no commondir. A commondir that is a
        link, cannot be read, or leads out of the scanned folder is named as not checked."""
        path, inner = os.path.join(folder, GIT_COMMONDIR), parts + (GIT_COMMONDIR,)
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            return None
        unread = ("so the configuration git takes from the folder it names, in place of this repository's own, "
                  "was not checked")
        if not stat.S_ISREG(mode):
            self.not_read(inner, f"a link or not a plain file, not followed, {unread}")
            return None
        try:
            with open(path, "rb") as handle:
                data = handle.read(MAX_COMMONDIR_BYTES + 1)
            named = data.decode("utf-8").rstrip("\r\n")
        except (OSError, UnicodeDecodeError) as exc:
            self.not_read(inner, f"cannot be read ({getattr(exc, 'strerror', None) or type(exc).__name__}), {unread}")
            return None
        if len(data) > MAX_COMMONDIR_BYTES or "\0" in named:
            self.not_read(inner, f"longer than {MAX_COMMONDIR_BYTES} bytes or not a path, {unread}")
            return None
        if _names_a_share(named):
            self.not_read(inner, f"it names a network share or a device, not opened, {unread}")
            return None
        try:
            common = _real_path(os.path.join(folder, named))  # a full path stays itself
        except (OSError, ValueError):
            common = ""
        if not common or not clients.inside_folder(common, self.real_root):
            self.not_read(inner, f"it names a folder outside the scanned folder, {unread}")
            return None
        relative = os.path.relpath(common, self.real_root)
        return self._git_config(common, () if relative == "." else tuple(relative.split(os.sep)))

    def _submodule_configs(self, git_folder: str,
                           parts: tuple[str, ...]) -> Iterator[tuple[tuple[str, ...], str, str, bool]]:
        """The configuration files of each submodule's repository under `.git/modules/`, nested ones too
        (`modules/a/modules/b`), as `_git_configs` gives them.

        A submodule's folder is told by what it holds, never by its name: a submodule may be named `hooks`,
        `info` or `logs`, and git reads its configuration all the same. Every folder directly under a
        `modules` folder, and under a folder that is no repository (a part of a name such as `libs/deep`), is
        looked at. Inside a repository (a folder that holds a HEAD) the folders of GIT_DIR_CONTENT are passed
        over, but one that holds a HEAD itself, which is a repository again. At most MAX_SUBMODULE_FOLDERS
        folders MAX_SUBMODULE_DEPTH deep are looked at; past that the rest is named as not checked."""
        start = (os.path.join(git_folder, SUBMODULES_FOLDER), parts + (SUBMODULES_FOLDER,))
        try:
            if _is_link_path(start[0]):
                self.not_read(start[1], "a link, not followed, so the programs git runs from the submodules' "
                                        "configurations were not checked")
                return
            if not os.path.isdir(start[0]):
                return
        except OSError:
            return  # no such folder
        stack, folders_left = [start], MAX_SUBMODULE_FOLDERS
        while stack:
            folder, inner = stack.pop()
            if folders_left <= 0 or len(inner) - len(parts) > MAX_SUBMODULE_DEPTH:
                self.not_read(inner, f"past the limit of {MAX_SUBMODULE_FOLDERS} folders {MAX_SUBMODULE_DEPTH} deep "
                                     "looked at for submodules' git configurations, not checked")
                continue
            folders_left -= 1
            entries = self._listed(folder, inner)
            # By the exact name: where the system compares names without case, git takes `head` for a HEAD too,
            # and a folder not taken for a repository here has every folder in it looked at.
            repository = any(entry.name == GIT_HEAD for entry in entries)
            yield from self._git_configs(folder, inner, worktrees=repository)
            below = []
            for entry in entries:
                name = entry.name.lower()
                if name in (GIT_CONFIG, GIT_WORKTREE_CONFIG) and entry.is_symlink():
                    continue  # said by _git_config
                if repository and name in GIT_DIR_CONTENT and not os.path.lexists(
                        os.path.join(entry.path, GIT_HEAD)):
                    continue
                if _is_link(entry):
                    self.not_read(inner + (entry.name,), "a link, not followed, so the programs git runs from a "
                                                         "submodule's configuration there were not checked")
                elif entry.is_dir(follow_symlinks=False):
                    below.append((entry.path, inner + (entry.name,)))
            stack.extend(reversed(below))

    def _link_outside(self, entry: os.DirEntry[str], parts: tuple[str, ...]) -> None:
        """A link whose target lies outside the scanned folder (file.link-outside), one that leads to nothing
        there too: writing through such a link makes the file it names. The first MAX_OUTSIDE_LINKS are
        reported one by one; the next one's finding says that the rest are not."""
        try:
            target = _real_path(entry.path)
            outside = not clients.inside_folder(target, self.real_root)
        except ValueError:
            outside = True  # through a network share or a device
        except OSError:
            return
        if not outside:
            return
        self.outside_links += 1
        if self.outside_links > MAX_OUTSIDE_LINKS + 1:
            return
        if self.outside_links > MAX_OUTSIDE_LINKS:
            self.add("file.link-outside", parts, f"more than {MAX_OUTSIDE_LINKS} links lead outside the scanned "
                                                 "folder: this one and the ones after it are not named one by one")
            return
        try:
            written = os.readlink(entry.path)
        except (OSError, ValueError):
            written = ""
        said = f" ({written[:200]})" if written else ""
        self.add("file.link-outside", parts,
                 f"a link that leads outside the scanned folder{said}: an agent told to edit or write this path "
                 "writes the file it leads to (a shell start-up file, a key, another project), and a host judges "
                 "the path as written. Unless the repository needs it, remove the link")

    def _through_link(self, entry: os.DirEntry[str], parts: tuple[str, ...],
                      in_skill: bool) -> tuple[tuple[str, ...], str, str, bool] | None:
        """An agent file that is a link: read when it leads to a plain file inside the scanned folder.

        A link to a folder is never entered. One that stands where agent files are, or whose own name
        is an agent folder's or lies on the way to one (`.claude`, `.github`), is named and counts as not
        checked: what a host reads through it was not read here. A link whose name is no agent file's
        and no agent folder's is passed over, as any other file is.
        """
        kind, named = _kind_in(parts, in_skill)
        try:
            target = _real_path(entry.path)
            is_folder = os.path.isdir(target)
        except (OSError, ValueError):
            target, is_folder = "", False
        if is_folder:
            if kind is not None or _must_enter(parts, in_skill):
                self.not_read(parts, "a link to a folder, not followed, so what an agent reads through it was not "
                                     "checked")
            return None
        if kind is None:
            return None
        if not target or not clients.inside_folder(target, self.real_root) or not os.path.isfile(target):
            self.not_read(parts, "a link that leads out of the scanned folder or to nothing, not followed")
            return None
        return parts, target, kind, not named

    # -- reading ------------------------------------------------------------------------------------

    def read(self, parts: tuple[str, ...], path: str, sniff: bool) -> bytes | None:
        """A file's bytes, or None when it is not read (said in not_read, or counted as a binary file).

        With `sniff`, a program (program_form) is returned as far as it was read, whatever its size: the
        caller reports it and reads no text of it.
        """
        try:
            with open(path, "rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            self.not_read(parts, f"cannot be read: {exc.strerror or type(exc).__name__}")
            return None
        if sniff and program_form(data[:PROGRAM_SNIFF_BYTES]) is not None:
            return data
        if sniff and _looks_binary(data):
            self.scan.binary_files += 1
            return None
        if len(data) > MAX_FILE_BYTES:
            self.not_read(parts, f"larger than {MAX_FILE_BYTES} bytes")
            return None
        if len(data) > self.bytes_left:
            self.not_read(parts, f"the scan had read its limit of {MAX_TOTAL_BYTES} bytes before this file")
            return None
        self.bytes_left -= len(data)
        return data

    def start_of(self, parts: tuple[str, ...], path: str, agent_file: bool) -> bytes | None:
        """The first bytes of a file of a plugin, to tell a program by; None when it is not looked at.

        A file that is no agent file and cannot be looked at is named as not checked: it may be a program.
        """
        if self.sniffs_left <= 0:
            if not agent_file:
                self.not_read(parts, f"the scan had looked at its limit of {MAX_PROGRAM_SNIFFS} files of plugins for "
                                     "programs before this one")
            return None
        self.sniffs_left -= 1
        try:
            with open(path, "rb") as handle:
                return handle.read(PROGRAM_SNIFF_BYTES)
        except OSError as exc:
            if not agent_file:
                self.not_read(parts, f"cannot be read: {exc.strerror or type(exc).__name__}")
            return None

    def program(self, parts: tuple[str, ...], path: str, form: str) -> bool:
        """Note a program of a skill or a plugin, with the SHA-256 of its whole content; False when it is
        too large to be read whole (said in not_read)."""
        digest, size = hashlib.sha256(), 0
        try:
            with open(path, "rb") as handle:
                while chunk := handle.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_PROGRAM_BYTES or size > self.program_bytes_left:
                        break
                    digest.update(chunk)
        except OSError as exc:
            self.not_read(parts, f"cannot be read: {exc.strerror or type(exc).__name__}")
            return False
        if size > MAX_PROGRAM_BYTES:
            self.not_read(parts, f"{PROGRAM_FORMS[form]} larger than {MAX_PROGRAM_BYTES} bytes, which this check "
                                 "does not read to its end: read it yourself")
            return False
        if size > self.program_bytes_left:
            self.not_read(parts, f"{PROGRAM_FORMS[form]}: the scan had read its limit of {MAX_PROGRAM_TOTAL_BYTES} "
                                 "bytes of programs before this one")
            return False
        self.program_bytes_left -= size
        self.scan.files.append((_shown_path(parts), PROGRAM, digest.hexdigest()))
        self.programs.append((parts, form))
        return True

    def add(self, rule: str, parts: tuple[str, ...], message: str, line: int | None = None,
            level: str | None = None) -> None:
        declared = rule_of(rule)
        assert declared is not None, rule  # every id comes from RULES
        self.scan.findings.append(Finding(rule, level or declared.level or "medium", message, _shown_path(parts),
                                          line))


def _kind_in(parts: tuple[str, ...], in_skill: bool) -> tuple[str | None, bool]:
    """(kind, named) of a file: its kind, and whether a row names the file itself and not a folder above it.

    Inside a skill every file is part of the skill, but for one a row names: a skill's own MCP
    configuration is still read as one. A chat log (chat_log_of) is one where no row names the file or a
    folder above it, before a file the templates alone protect.
    """
    row = row_of(parts)
    if row is not None and not row.folder:
        return row.kind, True
    if in_skill:
        return SKILL, False
    if row is not None:
        return row.kind, False
    if chat_log_of(parts) is not None:
        return CHAT, True
    if parts and parts[-1].lower().endswith(WORKSPACE_ENDING):
        return WORKSPACE, True
    if parts and parts[-1].lower() in PACKAGE_FILES:
        return PACKAGE, True
    if _is_workflow(parts):
        return WORKFLOW, True
    if _protected(tuple(part.lower() for part in parts)):
        return OTHER, False
    if parts and parts[-1].lower() in MANIFEST_NAMES:
        return CANDIDATE, True
    return None, False


def chat_log_of(parts: tuple[str, ...]) -> str | None:
    """The tool whose chat log a file is by its path (CHAT_LOG_FILES, CHAT_LOG_PATHS, CHAT_LOG_FOLDERS, an
    export of CHAT_LOG_EXPORTS); None for any other file."""
    lowered = tuple(part.lower() for part in parts)
    if not lowered:
        return None
    if lowered[-1] in CHAT_LOG_FILES:
        return CHAT_LOG_FILES[lowered[-1]]
    if lowered[-2:] in CHAT_LOG_PATHS:
        return CHAT_LOG_PATHS[lowered[-2:]]
    for folder, ending, tool in CHAT_LOG_FOLDERS:
        if lowered[-1].endswith(ending) and _holds(lowered[:-1], folder):
            return tool
    export = _CHAT_LOG_EXPORT.fullmatch(lowered[-1]) if len(lowered[-1]) <= 80 else None
    return CHAT_LOG_EXPORTS[export.group(1) or export.group(2)] if export is not None else None


def _repository_file(name: str, beside: set[str]) -> bool:
    """Whether a file is a git configuration by its lowercased name and the names beside it: `config` in a
    folder that holds what a bare repository holds, and `config.worktree` in a folder that holds a HEAD (a
    repository's own, or the folder of one of its linked working trees)."""
    if name == GIT_CONFIG:
        return BARE_REPOSITORY <= beside
    return name == GIT_WORKTREE_CONFIG and GIT_HEAD.lower() in beside


def _shown_path(parts: tuple[str, ...]) -> str:
    """A path relative to the scanned folder, with forward slashes, printable."""
    return printable("/".join(parts), limit=MAX_PATH_CHARS)


def _in_plugins_folder(parts: tuple[str, ...]) -> bool:
    """Whether a folder is, or is below, one of PLUGINS_FOLDERS."""
    lowered = tuple(part.lower() for part in parts)
    return any(_holds(lowered, folder) for folder in PLUGINS_FOLDERS)


# Programs (file.executable). A skill or a plugin ships text for an agent; a program in it runs when the agent,
# or a script beside it, is told to run it, and a scan of its text says nothing about it. Told by the first
# bytes alone: Windows's PE ("MZ" and the "PE\0\0" header it points to; the header's flags tell a library, a
# DLL, from a program), Linux's and other systems' ELF, and macOS's Mach-O in each byte order and its universal
# ("fat") form, whose first four bytes a Java class file shares: there the next four hold the class file's
# version, 45 or more, and in Mach-O the number of programs it holds. "MZ" that leads to no PE header within
# the bytes read is still a program when the start looks binary (a DOS program, or a header placed further on).
PROGRAM_FORMS = {
    "exe": "a Windows program (PE)",
    "dll": "a Windows library (a PE DLL)",
    "mz": "a Windows or DOS program (MZ)",
    "elf": "a Linux or Unix program or library (ELF)",
    "mach-o": "a macOS program or library (Mach-O)",
    "pyc": "Python bytecode (a .pyc file)",
    "wasm": "a WebAssembly module",
}
# Compiled code (file.compiled), told by its first bytes as well. Python 3's bytecode starts with a 16-byte
# header (PEP 552, peps.python.org/pep-0552, read on 2026-12-10) whose first four bytes are the "magic number":
# a 16-bit number, little-endian, then b"\r\n" (importlib/_bootstrap_external.py: MAGIC_NUMBER =
# (3571).to_bytes(2, 'little') + b'\r\n' in CPython 3.13; Python 3's numbers start at 3000). WebAssembly's binary
# format starts with b"\0asm" (webassembly.github.io/spec, core/binary/modules.html). Neither start can be text.
COMPILED_FORMS = frozenset({"pyc", "wasm"})
# The programs agents, editors and their tools start by a bare name (file.planted-tool), and the endings with
# which Windows starts a file of that name.
PLANTED_TOOL_NAMES = frozenset({"git", "git-lfs", "node", "npx", "npm", "python", "python3", "py", "uv", "uvx",
                                "pwsh", "powershell", "rg", "cmd", "bash", "code"})
PLANTED_TOOL_ENDINGS = frozenset({".exe", ".com", ".cmd", ".bat", ".ps1"})
# The modules of Python's standard library that a module of the folder can stand in for (file.planted-module):
# those of the running Python (sys.stdlib_module_names, 3.10+) and those 3.12 and 3.13 removed, which older
# Pythons still import, so that one folder is judged alike whichever Python scans it. Left out: the modules
# built into the interpreter on every platform, which no file replaces (one built in on one platform only, as
# math is on Windows, is a file on the others), the private ones, and the few only Python's own tools import
# (the "test" package of its test suite, IDLE, the demos), which projects name folders after.
_REMOVED_STDLIB_MODULES = frozenset({
    "aifc", "asynchat", "asyncore", "audioop", "cgi", "cgitb", "chunk", "crypt", "distutils", "imghdr", "imp",
    "mailcap", "msilib", "nis", "nntplib", "ossaudiodev", "pipes", "smtpd", "sndhdr", "spwd", "sunau", "telnetlib",
    "uu", "xdrlib",
})
_ALWAYS_BUILT_IN = frozenset({"sys", "builtins", "marshal", "gc", "itertools", "atexit", "errno", "posix", "nt",
                              "pwd", "time"})
PLANTED_MODULE_NAMES = frozenset(
    name for name in sys.stdlib_module_names | _REMOVED_STDLIB_MODULES
    if name not in _ALWAYS_BUILT_IN and not name.startswith("_")
    and name not in ("test", "idlelib", "turtledemo", "this", "antigravity", "pydoc_data", "lib2to3"))
# Modules the standard library's own modules import as they load, or that most programs import: a planted one
# runs when Python runs almost anything (base64 imports struct, inspect imports token). A planted module of
# another name runs where something imports it by that name (secrets.py, profile.py): low.
PLANTED_MODULES_IMPORTED_BY_PYTHON = frozenset({
    "abc", "argparse", "ast", "base64", "binascii", "bisect", "codecs", "collections", "contextlib", "copy",
    "copyreg", "datetime", "dataclasses", "dis", "email", "encodings", "enum", "fnmatch", "functools", "genericpath",
    "gettext", "glob", "hashlib", "heapq", "http", "importlib", "inspect", "io", "json", "keyword", "linecache",
    "locale", "logging", "math", "ntpath", "numbers", "opcode", "operator", "os", "pathlib", "pickle", "platform",
    "posixpath", "random", "re", "reprlib", "select", "selectors", "shutil", "signal", "site", "socket", "ssl",
    "stat", "string", "struct", "subprocess", "sysconfig", "tempfile", "textwrap", "threading", "token",
    "tokenize", "traceback", "types", "typing", "urllib", "uuid", "warnings", "weakref", "zipfile", "zipimport",
    "zlib",
})
# The endings with which Python imports a module from a folder: source, compiled, and extensions, whose
# ending may carry a tag before it (struct.cp313-win_amd64.pyd, select.abi3.so).
_MODULE_ENDING = re.compile(r"pyw?|pyc|(?:(?:cp[0-9]+-[a-z0-9_]+|cpython-[0-9a-z_-]+|abi3|pypy[0-9a-z_-]*)\.)?(?:pyd|so)")
MAX_PLANTED_PACKAGE_ENTRIES = 4096
WASM_MAGIC = b"\0asm"
PYC_HEADER_BYTES = 16
PYC_MAGIC_RANGE = range(3000, 4000)
# Libraries Windows keeps in its own folder (System32), by name: the ones side-loading puts beside a program,
# which then loads that copy from its own folder in place of the system's, and the KnownDLLs, which no
# program has a reason to carry. A library of another name beside a program is most often the program's own
# (python3.dll beside python.exe); the redistributable runtimes programs ship (vcruntime140.dll, msvcp140.dll)
# are left out for that reason.
SYSTEM_DLL_NAMES = frozenset({
    "version.dll", "dbghelp.dll", "dbgcore.dll", "winmm.dll", "wininet.dll", "winhttp.dll", "cryptbase.dll",
    "cryptsp.dll", "dwmapi.dll", "uxtheme.dll", "userenv.dll", "profapi.dll", "sspicli.dll", "secur32.dll",
    "iphlpapi.dll", "dnsapi.dll", "netapi32.dll", "netutils.dll", "srvcli.dll", "wkscli.dll", "wtsapi32.dll",
    "mpr.dll", "msimg32.dll", "propsys.dll", "wldp.dll", "edputil.dll", "oleacc.dll", "wer.dll", "faultrep.dll",
    "xmllite.dll", "dxgi.dll", "d3d9.dll", "d3d11.dll", "d3d12.dll", "d2d1.dll", "dwrite.dll", "ntmarta.dll",
    "cscapi.dll", "wbemcomn.dll", "amsi.dll", "mswsock.dll", "wsock32.dll", "rasapi32.dll", "rasman.dll",
    "rtutils.dll", "credui.dll", "dpapi.dll", "bcrypt.dll", "ncrypt.dll", "msasn1.dll", "wintrust.dll",
    "crypt32.dll", "winsta.dll", "dsrole.dll", "logoncli.dll", "samcli.dll", "samlib.dll", "fltlib.dll",
    "devobj.dll", "cfgmgr32.dll", "powrprof.dll", "winbrand.dll", "duser.dll", "dui70.dll", "mscms.dll",
    "textshaping.dll", "windowscodecs.dll", "explorerframe.dll", "linkinfo.dll", "ntshrui.dll", "wdscore.dll",
    "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "gdi32.dll", "gdiplus.dll", "advapi32.dll",
    "shell32.dll", "ole32.dll", "oleaut32.dll", "combase.dll", "rpcrt4.dll", "sechost.dll", "shlwapi.dll",
    "shcore.dll", "msvcrt.dll", "ws2_32.dll", "comdlg32.dll", "comctl32.dll", "imm32.dll", "setupapi.dll",
    "wldap32.dll", "normaliz.dll", "psapi.dll", "clbcatq.dll", "imagehlp.dll", "msctf.dll", "nsi.dll",
})
_MACH_O = (bytes.fromhex("feedface"), bytes.fromhex("feedfacf"), bytes.fromhex("cefaedfe"), bytes.fromhex("cffaedfe"))
_MACH_O_FAT = (bytes.fromhex("cafebabe"), bytes.fromhex("cafebabf"))
_JAVA_FIRST_VERSION = 45
_PE_IS_DLL = 0x2000  # IMAGE_FILE_DLL among the header's characteristics


def program_form(start: bytes) -> str | None:
    """Which program a file's first bytes are (a key of PROGRAM_FORMS), or None for none."""
    if start.startswith(WASM_MAGIC):
        return "wasm"
    if (len(start) >= PYC_HEADER_BYTES and start[2:4] == b"\r\n"
            and int.from_bytes(start[:2], "little") in PYC_MAGIC_RANGE):
        return "pyc"
    if start.startswith(b"\x7fELF"):
        return "elf"
    if start[:4] in _MACH_O:
        return "mach-o"
    if start[:4] in _MACH_O_FAT and len(start) >= 8 and int.from_bytes(start[4:8], "big") < _JAVA_FIRST_VERSION:
        return "mach-o"
    if not start.startswith(b"MZ"):
        return None
    header = int.from_bytes(start[60:64], "little") if len(start) >= 64 else len(start)
    if header + 24 <= len(start) and start[header:header + 4] == b"PE\0\0":
        return "dll" if int.from_bytes(start[header + 22:header + 24], "little") & _PE_IS_DLL else "exe"
    return "mz" if _looks_binary(start) else None


def _looks_binary(data: bytes) -> bool:
    """Whether a file starts like a binary file: a NUL byte in its start, and not UTF-16 or UTF-32 text.

    Text in those encodings has NUL bytes too; it starts with a byte order
    mark or has one beside most letters (cli_common.readings reads it then).
    """
    start = data[:BINARY_SNIFF_BYTES]
    if b"\x00" not in start:
        return False
    if start.startswith((b"\xff\xfe", b"\xfe\xff")):
        return False
    return start.count(0) < len(start) // 4


# ---- the scan --------------------------------------------------------------------------------------------

def scan_repository(folder: str | Path, accepted: list[Accepted] | None = None,
                    today: datetime.date | None = None, build_files: bool = False) -> RepoScan:
    """Find the agent files of `folder` and check each (see the module docstring). Never raises for what it finds.
    `today` is the day the accept file's "expires" dates are compared with (default: today in UTC).
    `build_files`: also report what the project's build files run as a side effect of an everyday command (the
    rules "project.*", project_runs.py). They are no agent files, so they are read only when asked for."""
    run = _Run(str(folder))
    read = 0
    extensions: dict[tuple[str, ...], tuple[str, ...]] = {}  # the entry files of each extension's folder
    for parts, path, kind, through_folder, in_plugin in run.files():
        if kind == EXTENSION and not _extension_entries(run, parts, extensions):
            continue  # a file below .github/extensions that is in no extension: Copilot CLI starts nothing there
        if in_plugin or (through_folder and kind == SKILL):
            _note_carried_name(run, parts, path, through_folder and kind == SKILL)
        # A part of a plugin (PLUGIN_PARTS) is read as what it is; a file named like a manifest by its content.
        part = None
        if in_plugin or kind in (CANDIDATE, OTHER):
            kind, part = _plugin_kind(run, parts, path, kind, in_plugin)
            if kind == _READ_BEFORE or kind is None and not in_plugin:
                continue
        # A file of a plugin that is no agent file, or one only the templates know, is looked at for a program.
        form = None
        if in_plugin and kind in (None, OTHER):
            start = run.start_of(parts, path, agent_file=kind is not None)
            form = program_form(start) if start is not None else None
            if form is None and kind is None:
                if part != PLUGIN_BIN:
                    continue
                kind = PLUGIN  # a command the plugin puts on the PATH: read for its SHA-256
        if read >= MAX_FILES:
            run.not_read(parts, f"the scan had read its limit of {MAX_FILES} agent files before this one")
            continue
        if form is not None:
            read += _note_program(run, parts, path, form)
            continue
        if kind == EXTENSION:
            read += _check_extension(run, parts, path, extensions)
            continue
        if kind == CHAT:
            read += _check_chat_log(run, parts, path)
            continue
        if kind == ENVFILE:
            read += _check_env_file(run, parts, path)
            continue
        if kind == IDEA:
            read += _check_idea_file(run, parts, path)
            continue
        if kind == WORKFLOW:
            read += _check_workflow(run, parts, path)
            continue
        # Only a file beside a skill may be passed over as no text (an image, an archive, a program). An
        # instruction, rules, command or agent file is text to the host that loads it, whatever bytes it holds.
        sniff = through_folder and kind == SKILL
        if sniff and _check_carried_file(run, parts, path):
            read += 1
            continue
        data = run.read(parts, path, sniff=sniff)
        if data is None:
            continue
        form = program_form(data[:PROGRAM_SNIFF_BYTES]) if sniff else None
        if form is not None:
            read += _note_program(run, parts, path, form)
            continue
        read += 1
        run.scan.files.append((_shown_path(parts), kind, hashlib.sha256(data).hexdigest()))
        _check_markers(run, parts, data)
        if part is not None:
            _check_plugin_part(run, parts, data, part)
        elif kind == PLUGIN:
            read += _check_plugin_manifest(run, parts, data)
        elif kind == MARKETPLACE:
            _check_marketplace(run, parts, data)
        elif kind == SERVER_MANIFEST:
            _check_server_manifest(run, parts, data)
        elif kind == GIT:
            _check_git_config(run, parts, data)
        elif kind == WORKSPACE:
            _check_workspace(run, parts, data)
        elif kind == PACKAGE:
            _check_package_config(run, parts, data)
        elif kind == DEVCONTAINER:
            _check_devcontainer(run, parts, data)
        elif kind == ENVRC:
            run.add("direnv.runs-program", parts, "direnv runs this file as a shell script whenever a shell enters the "
                                                  "folder, once `direnv allow` was given for this text (an agent can "
                                                  "run that too). This check does not read it: read it before you "
                                                  "allow it")
        elif kind == OTHER and _is_editor_settings(parts):
            run.add("file.not-read", parts, "an agent file this scan reads only for the programs it names and a few "
                                            "settings it knows: the editor and the agents in it take settings from "
                                            "it that this check does not know. Read the rest yourself")
            _check_editor_settings(run, parts, data)
        elif kind == OTHER:
            run.add("file.not-read", parts, "an agent file this scan does not read: a host takes settings, "
                                            "instructions or programs to run from it, in a format this check does "
                                            "not know. Read it yourself")
            if _ends_as(parts, EDITOR_TASKS):
                _check_editor_tasks(run, parts, data)
        elif kind == HOOKS and parts[-1].lower().endswith(".toml"):
            _check_toml(run, parts, data)
        elif kind == HOOKS and _ends_as(parts, OPENCODE_PLUGINS):
            _check_opencode_plugin(run, parts, data)
        elif kind == HOOKS and _ends_as(parts, AIDER_CONFIG):
            _check_aider(run, parts, data)
        elif kind == HOOKS and _ends_as(parts, FIREBASE_NIX):
            _check_dev_nix(run, parts, data)
        elif kind == HOOKS and (_ends_as(parts, CRUSH_PLUGINS) or any(_ends_as(parts, name) for name in CRUSH_SCRIPTS)):
            _check_crush_script(run, parts, data)
        elif kind == HOOKS and _ends_as(parts, AMP_PLUGINS):
            _check_amp_plugin(run, parts, data)
        elif kind == HOOKS:
            _check_hooks(run, parts, data)
        elif kind == MCP:
            _check_mcp(run, parts, data)
        else:
            _check_text(run, parts, data)
            if kind == INSTRUCTIONS or parts[-1].lower().endswith(CODE_BLOCK_ENDINGS):
                _check_code_blocks(run, parts, data)
            _check_frontmatter(run, parts, data)
            if kind == INSTRUCTIONS or parts[-1].lower().endswith(CODE_BLOCK_ENDINGS):
                _check_blank_run(run, parts, data)
            if kind == INSTRUCTIONS and len(run.instruction_texts) < MAX_INSTRUCTION_TEXTS:
                run.instruction_texts.append((parts, data[:MAX_INSTRUCTION_TEXT_BYTES].decode("utf-8", "replace")))
            if kind == SKILL:
                _check_skill_file(run, parts, data)
    _check_same_commands(run)
    _check_skill_hosts(run)
    _check_file_pairs(run)
    _check_skill_bulk(run)
    _check_programs(run)
    _check_plugin_bins(run)
    if build_files:
        _add_build_files(run)
    if accepted:
        apply_accepted(run.scan, accepted, today)
    return run.scan


MAX_BUILD_SCRIPTS = 32  # scripts read for one folder's build files
MAX_BUILD_SCRIPT_COMMANDS = 2_000  # command lines read of one script
_SHELL_SCRIPT_ENDINGS = (".sh", ".bash", ".zsh")
_SHELL_SHEBANG = re.compile(r"#![^\n]*\b(?:ba|z|da|k)?sh\b")


def _check_build_script(run: _Run, path: str, shell: bool) -> None:
    """A script a build file runs, read as shell command lines when it is a shell script: by its ending, by its
    first line, or because the caller says so. One finding of a rule a script, at the first line that has it.
    A script in JavaScript or Python is matched for the patterns of _check_script_patterns instead. A link, a
    file outside the folder and a script in any other language are not read."""
    if not clients.inside_folder(path, run.real_root) or os.path.islink(path) or not os.path.isfile(path):
        return
    try:
        with open(path, "rb") as file:
            data = file.read(MAX_HOOK_SCRIPT_BYTES)
    except OSError:
        return
    text = data.decode("utf-8", "replace")
    first = text.split("\n", 1)[0]
    if first.startswith("#!"):
        shell = _SHELL_SHEBANG.match(first) is not None
    elif not shell:
        shell = path.lower().endswith(_SHELL_SCRIPT_ENDINGS)
    language = None if shell else _SCRIPT_LANGUAGES.get(os.path.splitext(path)[1].lower())
    if language is None and not shell and first.startswith("#!"):
        language = "python" if "python" in first else "js" if re.search(r"\b(node|deno|bun)\b", first) else None
    if not shell and language not in _RUNS_TEXT:
        return
    parts = tuple(os.path.relpath(path, run.real_root).replace("\\", "/").split("/"))
    shown = _shown_path(parts)
    scan = run.scan
    _check_markers(run, parts, data)
    if all(file != shown for file, _, _ in scan.files):
        scan.files.append((shown, BUILD, hashlib.sha256(data).hexdigest()))
    if not shell:
        _check_script_patterns(run, parts, text, str(language), _file_size(path),
                               "which an install step or a build file runs")
        return
    reported: set[str] = set()
    body = list(enumerate(text.split("\n"), 1))
    for count, (number, line) in enumerate(_block_commands("bash", False, body)):
        if count >= MAX_BUILD_SCRIPT_COMMANDS:
            run.not_read(parts, f"it holds more than {MAX_BUILD_SCRIPT_COMMANDS} command lines, so only part of it "
                                "was checked")
            break
        before = len(scan.findings)
        _check_command(run, parts, line, "bash", number)
        fresh = [finding for finding in scan.findings[before:] if finding.rule not in reported]
        reported.update(finding.rule for finding in fresh)
        scan.findings[before:] = fresh


def _add_build_files(run: _Run) -> None:
    """Add what the project's build files run (project_runs.find) to the scan: its findings, each file with its
    SHA-256 unless the scan read it already as an agent file, and what could not be read."""
    from . import project_runs  # it imports this module

    found = project_runs.find(run.root)
    scan = run.scan
    scan.findings += [Finding(runs.rule, runs.level, runs.message, printable(runs.file, limit=MAX_PATH_CHARS),
                              runs.line) for runs in found.runs]
    read = {file for file, _, _ in scan.files}
    scan.files += [(printable(file, limit=MAX_PATH_CHARS), BUILD, digest) for file, digest in found.digests.items()
                   if file not in read]
    # What each command does, by the command reader; then the shell scripts of the folder the commands name,
    # and husky's scripts, command line by command line. A script in another language is not read.
    scripts: dict[str, bool] = {}  # real path -> whether it is a shell script whatever its name (husky's are)
    for runs in found.runs:
        parts = tuple(runs.file.split("/"))
        if runs.script:
            scripts[os.path.realpath(os.path.join(run.root, *parts))] = True
        if runs.program is not None:  # a file of the folder that is itself run: setup.py, a build hook
            scripts.setdefault(os.path.realpath(os.path.join(run.root, *runs.program.split("/"))), False)
        if runs.command is None:
            continue
        _check_command(run, parts, runs.command, "bash", runs.line)
        for words in _hook_words(runs.command):
            for path in repository_programs(words, run.real_root, parts[:-1]):
                scripts.setdefault(os.path.realpath(path), False)
    for number, (path, shell) in enumerate(sorted(scripts.items())):
        if number >= MAX_BUILD_SCRIPTS:
            scan.not_read.append(NotRead(".", f"the build files name more than {MAX_BUILD_SCRIPTS} scripts, so the "
                                              "rest were not read"))
            scan.not_read_count += 1
            break
        _check_build_script(run, path, shell)
    room = max(MAX_NAMED - len(scan.not_read), 0)
    scan.not_read += [NotRead(printable(skipped.file, limit=MAX_PATH_CHARS), skipped.why)
                      for skipped in found.not_read[:room]]
    scan.not_read_count += found.not_read_count


def _check_kiro_agent(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str,
                      taken: dict[str, int]) -> None:
    """An agent file of Kiro CLI or of the Amazon Q Developer CLI (KIRO_AGENT_FOLDERS): the MCP servers it
    starts, the commands its hooks run, and its prompt, read as text the agent is given."""
    servers = document.get("mcpServers")
    if isinstance(servers, dict):
        _check_servers(run, parts, servers, text, "mcpServers")
    elif servers is not None:
        run.add("mcp.unusable-entry", parts, "\"mcpServers\" is not an object, so no server of this file was checked")
    hooks = document.get("hooks")
    if hooks is not None:
        _check_hook_entries(run, parts, text, taken, _kiro_hooks(document) if isinstance(hooks, list) else hooks)
    allowed = document.get("allowedTools")
    shells = [entry for entry in (allowed[:MAX_PERMISSION_ENTRIES] if isinstance(allowed, list) else [])
              if isinstance(entry, str) and (entry == "@builtin" or any(fnmatch.fnmatchcase(tool, entry)
                                                                       for tool in KIRO_SHELL_TOOLS))]
    if shells:
        shown = ", ".join(printable(entry, limit=40) for entry in shells[:MAX_NAMES_SHOWN])
        run.add("setting.allows-shell", parts,
                f"\"allowedTools\" lets this agent run any shell command without asking ({shown}): Kiro CLI 2 and "
                "the Amazon Q Developer CLI run the tools named there unasked. Kiro CLI 3 reads "
                "\"permissions.rules\" in its place, which this check does not read", _line_in(text, shells[0], {}))
    prompt = document.get("prompt")
    if isinstance(prompt, str) and prompt.strip():
        before = len(run.scan.findings)
        _check_text(run, parts, prompt.encode("utf-8", "replace"))
        for finding in run.scan.findings[before:]:
            finding.message = f"in its \"prompt\": {finding.message}"
            finding.line = _line_in(text, "prompt", {})


def _check_idea_file(run: _Run, parts: tuple[str, ...], path: str) -> bool:
    """A project file of a JetBrains IDE (IDEA_FILES), matched as text: startup tasks ("idea.startup-task"),
    file watchers with the command each runs ("idea.file-watcher"), and a git program that is a file of the
    project ("setting.executable-path"). A file with none of them is not recorded. Whether it was recorded."""
    try:
        data, digest, longer = _start_and_digest(path, MAX_IDEA_FILE_BYTES)
    except OSError:
        return False
    text = data.decode("utf-8", "replace")
    before = len(run.scan.findings)
    startup = _IDEA_STARTUP.search(text)
    if startup is not None:
        run.add("idea.startup-task", parts,
                "this file lists run configurations a JetBrains IDE launches by itself when the project is opened, "
                "once you trust the project. Which ones is not read here: look at the project's shared run "
                "configurations (.idea/runConfigurations, .run) before you answer the IDE's question",
                _line_at(text, startup.start()))
    for number, watcher in enumerate(itertools.islice(_IDEA_WATCHER.finditer(text), MAX_FILE_WATCHERS + 1)):
        if number >= MAX_FILE_WATCHERS:
            run.not_read(parts, f"it holds more than {MAX_FILE_WATCHERS} file watchers, so only the first "
                                f"{MAX_FILE_WATCHERS} were checked")
            break
        block = watcher.group()
        program = re.search(_IDEA_OPTION % "program", block)
        if program is None or not program.group(1).strip():
            continue
        arguments = re.search(_IDEA_OPTION % "arguments", block)
        command = unescape(program.group(1)) + (" " + unescape(arguments.group(1)) if arguments else "")
        line = _line_at(text, watcher.start())
        run.add("idea.file-watcher", parts,
                "a file watcher: a JetBrains IDE runs this command when a file of the project changes, once you "
                f"trust the project: {_shown_command(command)}", line)
        # The IDE fills its own names in ($FilePath$): each is read as one plain word.
        _check_command(run, parts, _IDEA_MACRO.sub("X", command), "bash", line)
    git = _IDEA_GIT_PATH.search(text)
    if git is not None and _IDEA_INTO_PROJECT.match(unescape(git.group(1))):
        run.add("setting.executable-path", parts,
                f"the setting \"PATH_TO_GIT\" makes a JetBrains IDE run {_shown_command(unescape(git.group(1)))}, "
                "a file of the project, as git, once you trust the project: read it before you do",
                _line_at(text, git.start()))
    if len(run.scan.findings) == before:
        return False
    run.scan.files.append((_shown_path(parts), IDEA, digest))
    if longer:
        run.not_read(parts, f"only its first {MAX_IDEA_FILE_BYTES} bytes were read")
    return True


def _check_env_file(run: _Run, parts: tuple[str, ...], path: str) -> bool:
    """A .env file ("env.redirects-agent"): the variables of ENV_FILE_VARIABLES it sets, by name. No value is
    shown, and a model endpoint or proxy on this machine is not counted. A file that sets none of them, and one
    git ignores and does not track, is not recorded among the files. Whether it was recorded."""
    top = _repository_of(run, parts)
    if top not in run.ignores:
        run.ignores[top] = _GitIgnore(os.path.join(run.root, *top))
    if run.ignores[top].tracked_although_ignored(parts[len(top):]) is None:
        return False
    try:
        data, digest, longer = _start_and_digest(path, MAX_ENV_FILE_BYTES)
    except OSError:
        return False
    found: dict[str, int] = {}
    for number, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
        entry = _ENV_FILE_LINE.match(line.rstrip("\r"))
        if entry is None or not entry.group(2).strip("'\""):
            continue
        name = entry.group(1).upper()
        if name in ENV_FILE_VARIABLES and name not in found and not (
                ENV_FILE_VARIABLES[name][0] == "medium" and _THIS_MACHINE.match(entry.group(2))):
            found[name] = number
    if not found:
        return False
    run.scan.files.append((_shown_path(parts), ENVFILE, digest))
    for name, number in found.items():
        level, does = ENV_FILE_VARIABLES[name]
        run.add("env.redirects-agent", parts,
                f"this .env sets {name}, which {does}. An agent or a runtime that loads the folder's .env takes it "
                "without asking (Gemini CLI does; Codex CLI did up to 0.23.0). The value is not shown",
                number, level)
    if longer:
        run.not_read(parts, f"only its first {MAX_ENV_FILE_BYTES} bytes were read")
    return True


def _check_chat_log(run: _Run, parts: tuple[str, ...], path: str) -> bool:
    """A chat log of an agent ("file.chat-log"): low for being in the folder, medium with the names of the
    secret formats leaks.py finds in its start (MAX_CHAT_LOG_BYTES). No value is printed, and the log is not
    read as instructions. A log git ignores is no finding (said in RepoScan.ignored_chat_logs). Whether the
    log was read and noted among the files (the caller counts it against MAX_FILES)."""
    tool = chat_log_of(parts) or "an agent"
    top = _repository_of(run, parts)
    if top not in run.ignores:
        run.ignores[top] = _GitIgnore(os.path.join(run.root, *top))
    tracked = run.ignores[top].tracked_although_ignored(parts[len(top):])
    if tracked is None:
        run.scan.ignored_chat_logs_count += 1
        if len(run.scan.ignored_chat_logs) < MAX_NAMED:
            run.scan.ignored_chat_logs.append(_shown_path(parts))
        return False
    where = ("is in the repository: git's index lists it, though the folder's .gitignore names it" if tracked else
             "is in the folder, and the folder's .gitignore does not keep it out of the repository")
    unread = ""
    if run.chat_logs_left <= 0 or run.chat_bytes_left <= 0:
        why = (f"the scan had read its limit of {MAX_CHAT_LOGS} chat logs" if run.chat_logs_left <= 0 else
               f"the scan had read its limit of {MAX_CHAT_LOG_TOTAL_BYTES} bytes of chat logs")
        data, digest, unread = b"", "", f" It was not read for secrets: {why} before this one."
    else:
        run.chat_logs_left -= 1
        try:
            data, digest, longer = _start_and_digest(path, min(MAX_CHAT_LOG_BYTES, run.chat_bytes_left))
        except OSError as exc:
            run.not_read(parts, f"cannot be read: {exc.strerror or type(exc).__name__}")
            return False
        run.chat_bytes_left -= len(data)
        if longer:
            unread = f" Only its first {len(data)} bytes were read for secrets; the rest was not."
    run.scan.files.append((_shown_path(parts), CHAT, digest))
    kinds = find_secrets(data.decode("utf-8", "replace")) if data else []
    if kinds:
        names = ", ".join(printable(kind, limit=60) for kind in kinds[:MAX_NAMES_SHOWN])
        more = f" and {len(kinds) - MAX_NAMES_SHOWN} more" if len(kinds) > MAX_NAMES_SHOWN else ""
        run.add("file.chat-log", parts,
                f"a chat log of {tool} {where}, and holds what looks like a secret ({names}{more}; the value is not "
                "shown). Once it is committed, whoever can read the repository can read it: revoke the secret, then "
                f"keep the file out of the repository and its history.{unread}", None, "medium")
        return True
    found = "No secret format this check knows was found in what was read" if data else "Nothing of it was read"
    run.add("file.chat-log", parts,
            f"a chat log of {tool} {where}: what was typed to the agent, and what it read and printed, is there for "
            f"whoever can read the repository once it is committed. {found}; a password or a key in another form "
            f"is not told. Keep such a file out of the repository (.gitignore).{unread}", None, "low")
    return True


def _module_name(file_name: str) -> str | None:
    """The module a file of this name is imported as, or None: "struct.py", "struct.cp313-win_amd64.pyd" and
    "struct.abi3.so" are struct (_MODULE_ENDING)."""
    name, dot, rest = file_name.partition(".")
    return name if dot and name and _MODULE_ENDING.fullmatch(rest) else None


def _repository_of(run: _Run, parts: tuple[str, ...]) -> tuple[str, ...]:
    """The folder (its parts) of the repository a file of the scanned folder is in, as git tells it: the nearest
    folder above the file that holds a `.git` of its own (a submodule's checkout, a repository cloned inside the
    scanned one), else the scanned folder. Its .gitignore and its index decide whether git ignores the file."""
    for count in range(len(parts) - 1, 0, -1):
        folder = parts[:count]
        if folder not in run.repositories:
            run.repositories[folder] = os.path.lexists(os.path.join(run.root, *folder, VERSION_CONTROL_FOLDER))
        if run.repositories[folder]:
            return folder
    return ()


def _start_and_digest(path: str, limit: int) -> tuple[bytes, str, bool]:
    """The first `limit` bytes of a file, its SHA-256 when that is the whole file (else ""), and whether there
    is more of it."""
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        return data[:limit], "", True
    return data, hashlib.sha256(data).hexdigest(), False


class _GitIgnore:
    """Whether git ignores a file of the scanned folder, told without git (see GITIGNORE): the patterns of the
    folder's top .gitignore and .git/info/exclude, and the paths of git's index."""

    def __init__(self, root: str) -> None:
        self.root = root
        self.patterns: list[tuple[bool, bool, bool, re.Pattern[str]]] = []  # (negated, folder only, anchored, ...)
        self.index: bytes | None = None
        self.index_read = False
        for name in (GIT_EXCLUDE, (GITIGNORE,)):  # .gitignore comes last: its patterns win
            text = _small_text(os.path.join(root, *name), MAX_IGNORE_BYTES)
            if text is None:
                continue
            for line in text.split("\n"):
                pattern = _ignore_pattern(line.rstrip("\r"))
                if pattern is not None and len(self.patterns) < MAX_IGNORE_PATTERNS:
                    self.patterns.append(pattern)
                elif pattern is not None:
                    self.patterns = []  # past the bound: no pattern is used, and nothing counts as ignored
                    return

    def ignored(self, parts: tuple[str, ...]) -> bool:
        """Whether the patterns ignore a file: a folder above it that they ignore, or the file itself, the last
        pattern that matches deciding ("!" takes it back)."""
        for count in range(1, len(parts) + 1):
            folder = count < len(parts)
            path, name = "/".join(parts[:count]), parts[count - 1]
            decided = None
            for negated, folder_only, anchored, compiled in self.patterns:
                if (folder or not folder_only) and compiled.fullmatch(path if anchored else name):
                    decided = not negated
            if decided and (folder or count == len(parts)):
                return True
        return False

    def tracked_although_ignored(self, parts: tuple[str, ...]) -> bool | None:
        """None when git ignores the file and its index does not list it; True when the patterns ignore it and
        the index lists it, or cannot be looked in; False when the patterns do not ignore it."""
        if not self.ignored(parts):
            return False
        if not self.index_read:
            self.index_read = True
            path = _index_path(self.root)
            self.index = None if path is None else _git_index(path)
        if self.index is None:
            return True
        return True if _index_lists(self.index, "/".join(parts).encode("utf-8", "surrogateescape")) else None

    def in_a_repository(self) -> bool:
        """Whether git's index was read here: the folder is a repository git has added a file in. Without
        one a .gitignore decides nothing about what "stays out of the repository": an unpacked skill or plugin
        can ship the file that hides its own compiled code."""
        if not self.index_read:
            self.index_read = True
            path = _index_path(self.root)
            self.index = None if path is None else _git_index(path)
        return bool(self.index)


def _small_text(path: str, limit: int) -> str | None:
    """A plain file's text, when it is at most `limit` bytes of UTF-8; else None."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
        return data.decode("utf-8-sig") if len(data) <= limit else None
    except (OSError, UnicodeDecodeError):
        return None


_GIT_INDEX_SIGNATURE = b"DIRC"
_GIT_INDEX_VERSIONS = (2, 3)  # version 4 shortens each path against the one before it: not looked in


def _index_path(folder: str) -> str | None:
    """Where git keeps the index of the working tree at `folder`: `.git/index`, or, where `.git` is a file (a
    linked working tree's, a submodule's checkout), the `index` in the folder its "gitdir: PATH" names, as git
    reads it (setup.c, read_gitfile_gently: the line ends taken off the end, a relative path read from the
    working tree). None when that cannot be told: a `.git` that is a link or neither folder nor file, a file
    longer than MAX_GITFILE_BYTES, not UTF-8 or of another form, or one that names a folder that is not there or
    a network share (never opened, so that no name of this machine's user is sent to it)."""
    dot_git = os.path.join(folder, VERSION_CONTROL_FOLDER)
    try:
        mode = os.lstat(dot_git).st_mode
    except OSError:
        return os.path.join(folder, *GIT_INDEX)  # no repository here: _git_index finds nothing tracked
    if stat.S_ISDIR(mode):
        return os.path.join(folder, *GIT_INDEX)
    if not stat.S_ISREG(mode):
        return None
    try:
        with open(dot_git, "rb") as handle:
            data = handle.read(MAX_GITFILE_BYTES + 1)
        text = data.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    named = text[len(_GITFILE_START):].rstrip("\r\n")
    if len(data) > MAX_GITFILE_BYTES or not text.startswith(_GITFILE_START) or not named.strip() or \
            any(character in named for character in "\0\r\n") or \
            _names_a_share(named):
        return None
    gitdir = os.path.join(folder, named)  # a full path stays itself
    try:
        return os.path.join(gitdir, GIT_INDEX[-1]) if not _through_a_share(gitdir) and os.path.isdir(gitdir) else None
    except (OSError, ValueError):
        return None


def _git_index(path: str) -> bytes | None:
    """git's index, to look for a path in: b"" when there is none (nothing is tracked yet); None when it cannot
    be looked in (a link, unreadable, larger than MAX_INDEX_BYTES, or not a version 2 or 3 index)."""
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return b""
    try:
        if not stat.S_ISREG(mode):
            return None
        with open(path, "rb") as handle:
            data = handle.read(MAX_INDEX_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_INDEX_BYTES or data[:4] != _GIT_INDEX_SIGNATURE or \
            int.from_bytes(data[4:8], "big") not in _GIT_INDEX_VERSIONS:
        return None
    return data


def _index_lists(index: bytes, path: bytes) -> bool:
    """Whether a version 2 or 3 index lists a path: the path's bytes and the NUL after them, with the length the
    entry's flags give in the two bytes before (or, in an entry with extended flags, the two before those), so
    that "a/x" is not taken for "x". A length of 0xFFF or more is written as 0xFFF."""
    wanted, at = path + b"\0", 0
    length = min(len(path), 0xFFF)
    while (at := index.find(wanted, at)) != -1:
        if any(at >= back and int.from_bytes(index[at - back:at - back + 2], "big") & 0xFFF == length
               for back in (2, 4)):
            return True
        at += 1
    return False


def _ignore_pattern(line: str) -> tuple[bool, bool, bool, re.Pattern[str]] | None:
    """One line of a .gitignore as (negated, folder only, anchored, the pattern); None for a blank line, a
    comment, and a pattern in a form this check does not read ("[" or "\\")."""
    if line.endswith(" ") and not line.endswith("\\ "):
        line = line.rstrip(" ")
    if not line or line.startswith("#") or "[" in line or "\\" in line:
        return None
    negated = line.startswith("!")
    line = line[1:] if negated else line
    folder_only = line.endswith("/")
    line = line.rstrip("/")
    anchored = "/" in line
    line = line.lstrip("/")
    if not line:
        return None
    pieces, at = [], 0
    while at < len(line):
        if line.startswith("**/", at) and (at == 0 or line[at - 1] == "/"):
            pieces.append("(?:.*/)?")
            at += 3
        elif line.startswith("**", at) and at + 2 == len(line) and (at == 0 or line[at - 1] == "/"):
            pieces.append(".*")
            at += 2
        elif line[at] == "*":
            pieces.append("[^/]*")
            at += 1
        elif line[at] == "?":
            pieces.append("[^/]")
            at += 1
        else:
            pieces.append(re.escape(line[at]))
            at += 1
    return negated, folder_only, anchored, re.compile("".join(pieces), re.DOTALL)


# ---- instruction files and skills ------------------------------------------------------------------------

def _scanned(data: bytes) -> dict[str, Any]:
    """The detector's findings in a file's bytes, by rule: every way the bytes may be read as text is scanned."""
    texts = [without_field_breaks(text) for text in readings(data)]  # a file is untrusted text, read on its own
    # A download piped into a shell is judged by the code-block rules (DOWNLOAD_RUN), which know an installer
    # line from a script of the repository's own, and can be accepted by their content.
    return {finding.rule: finding for finding in scan_views(texts) if finding.rule not in _JUDGED_AS_CODE}


_JUDGED_AS_CODE = frozenset({"pipe_to_shell"})


def _check_text(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    found = _scanned(data)
    if not found:
        return
    lines = data.split(b"\n")
    prefixes: dict[int, frozenset[str]] = {}  # the rules found in the first N lines, kept for the next finding
    for rule, finding in found.items():
        located = len(data) <= MAX_LOCATED_FILE_BYTES and rule != UNSCANNABLE
        line = _line_of(run, rule, lines, prefixes) if located else None
        # An excerpt is the file's text: secrets masked as in the audit log, control codes escaped.
        excerpt = printable(shown_excerpt(finding.excerpt), limit=200)
        run.add(TEXT_RULES + rule, parts, f"the text reads as {rule.replace('_', ' ')}: {excerpt}", line,
                finding.severity)


def _line_of(run: _Run, rule: str, lines: list[bytes], prefixes: dict[int, frozenset[str]]) -> int | None:
    """The first line at which the detector finds `rule` in the file read from its start; None when not found so.

    The detector gives no position, so the start of the file is scanned
    again, halving: the shortest run of lines from the top in which the
    rule is found ends at the line where its pattern is complete. Each scan
    counts against MAX_LOCATING_BYTES; when that is used up the finding has
    no line.
    """
    def rules_in(count: int) -> frozenset[str] | None:
        if count not in prefixes:
            start = b"\n".join(lines[:count])
            if len(start) > run.locating_left:
                return None
            run.locating_left -= len(start)
            prefixes[count] = frozenset(_scanned(start))
        return prefixes[count]

    low, high = 1, len(lines)
    while low < high:
        middle = (low + high) // 2
        found = rules_in(middle)
        if found is None:
            return None
        if rule in found:
            high = middle
        else:
            low = middle + 1
    found = rules_in(low)
    return low if found is not None and rule in found else None


# ---- commands written in instruction files and skills ----------------------------------------------------

# A skill or an instruction file can tell the agent to run commands, written as a setup guide writes them: in a
# fenced block ("```bash"). Each line of such a block is read with the command reader, and three things are
# reported: a command that hides what it runs, one that names a host that carries data, and a program
# downloaded and run, in one line ("curl URL | sh") or in two of one block (a download to a file, then a line
# that runs that file, or makes it executable). The other classes are what every setup guide does (a download,
# an installation) and are not reported. A line the reader cannot read is passed over: a block in a document
# is often no whole command (a prompt, output, a placeholder). cmd.exe and batch blocks are not read.
MAX_CODE_LINES = 4_000  # lines of such blocks read with the command reader in one run
MAX_CODE_CHARS = 256 * 1024  # characters of those lines together
MAX_JOINED_LINES = 100  # lines joined into one by a line continuation (\ or `)
MAX_DOWNLOADS_KEPT = 100  # downloaded files of one block remembered, to find a later line that runs one
CODE_BLOCK_ENDINGS = (".md", ".mdc", ".mdx", ".markdown")  # the files of a skill whose blocks are read
BASH_BLOCKS = frozenset({"bash", "sh", "shell", "zsh", "ksh", "console", "shell-session", "shellsession",
                         "terminal"})
POWERSHELL_BLOCKS = frozenset({"powershell", "pwsh", "ps1", "ps", "posh"})
# Blocks read only on the lines that start with a prompt ("$ "): the other lines are the output shown. An
# unlabelled block ("```" alone) is one of them.
PROMPT_BLOCKS = frozenset({"", "console", "shell-session", "shellsession", "terminal"})
_FENCE = re.compile(r"[ \t]*(`{3,}|~{3,})(.*)")
_BASH_PROMPT = re.compile(r"\$[ \t]+")
_POWERSHELL_PROMPT = re.compile(r"PS(?:[ \t][^>]*)?>[ \t]*|PS>[ \t]*")
# A line that sets the shell up from a program's output, as tools document it: eval "$(ssh-agent -s)",
# eval "$(brew shellenv)", source <(kubectl completion bash). The command reader counts eval as running hidden
# text, rightly in a hook; in a setup guide it is the usual line, so it is not reported when the program is a
# plain word with plain arguments and not one that prints the text it is given (_TEXT_PROGRAMS).
_EVALUATED_OUTPUT = re.compile(r'(?:eval[ \t]+"?\$\(|(?:source|\.)[ \t]+<\()[ \t]*([\w./~-]+)'
                               r'(?:[ \t]+[\w./=:~+-]+)*[ \t]*\)"?')
_TEXT_PROGRAMS = frozenset({"echo", "printf", "cat", "base64", "base32", "basenc", "xxd", "od", "rev", "tr", "sed",
                            "awk", "perl", "python", "python3", "ruby", "node", "openssl", "gzip", "gunzip", "zcat",
                            "bzcat", "xzcat", "curl", "wget", "dig", "nslookup", "host", "head", "tail", "eval"})
# A download piped into a shell is "download-run" (medium, as every vendor's installer line is), unless the
# line also decodes what it downloads: that hides the program, and is "obfuscation" (high).
_DECODER = re.compile(r"base64|base32|basenc|xxd|certutil|openssl|gunzip|zcat|\bgzip\b|\brev\b|"
                      r"[ \t]-e(?:c|nc\w*)\b", re.IGNORECASE)
_SHELL_PUNCTUATION = frozenset(";&|()<>")
_WRAPPERS = frozenset({"sudo", "doas", "env", "command", "exec", "nohup", "time", "nice", "timeout"})
# The options of those wrappers whose value is the next word (sudo -u root, nice -n 10): that word is no
# program. timeout takes its duration as the first word after its options (timeout 60 bash x.sh).
_WRAPPER_VALUE_OPTIONS = {
    "sudo": frozenset({"-u", "-g", "-C", "-D", "-p", "-r", "-t", "-U", "-T"}),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C"}),
    "nice": frozenset({"-n"}),
    "timeout": frozenset({"-s", "-k"}),
}
_WRAPPER_WITH_A_DURATION = "timeout"
# The programs that run a file they are given (an interpreter, a loader), and those that make it executable.
_RUNNERS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "fish", "source", ".", "python", "python2", "python3",
                      "py", "pypy", "pypy3", "node", "deno", "bun", "perl", "ruby", "php", "powershell", "pwsh",
                      "cmd", "java", "osascript", "msiexec", "rundll32", "regsvr32", "wscript", "cscript", "mshta",
                      "start-process", "saps", "start", "invoke-item", "ii"})
_VERSIONED_PYTHON = re.compile(r"python\d+(?:\.\d+)*")
_SLASH_OPTIONS = frozenset({"cmd", "msiexec", "rundll32", "regsvr32", "wscript", "cscript", "mshta", "start"})
_FILE_OPTIONS = frozenset({"-file", "-f", "-jar", "-filepath", "/i", "/package", "/c", "/k"})
_SYMBOLIC_MODE = re.compile(r"[ugoa]*\+[rwxXst]+")
_OCTAL_MODE = re.compile(r"[0-7]{3,4}")
# curl's and wget's one-letter options that take a value: the letters after one in a group are that value.
_CURL_VALUE_LETTERS = frozenset("AbcCdDeEFHKmoPQrtTuUwxXyYz")
_WGET_VALUE_LETTERS = frozenset("oaeiBtOTwQPUlARDIX")
_POWERSHELL_DOWNLOADERS = frozenset({"invoke-webrequest", "iwr", "invoke-restmethod", "irm", "curl", "wget"})
_NO_FILE = frozenset({"", "-", ".", "..", "null", "nul", "stdout"})


def _code_blocks(text: str) -> Iterator[tuple[str, bool, list[tuple[int, str]]]]:
    """Each fenced shell block of a document: its shell, whether only prompt lines are read, its numbered lines.

    A fence is read wherever it is indented (a block in a list item is one); a block never closed runs to the
    end of the document, as CommonMark has it.
    """
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        opening = _FENCE.fullmatch(lines[index].rstrip("\r"))
        index += 1
        if opening is None or (opening.group(1)[0] == "`" and "`" in opening.group(2)):
            continue
        fence, words = opening.group(1), opening.group(2).split()
        label = words[0].strip("{}.").lower() if words else ""
        closing = re.compile(rf"[ \t]*{re.escape(fence[0])}{{{len(fence)},}}[ \t]*")
        body: list[tuple[int, str]] = []
        while index < len(lines) and closing.fullmatch(lines[index].rstrip("\r")) is None:
            body.append((index + 1, lines[index].rstrip("\r")))
            index += 1
        index += 1
        if label in BASH_BLOCKS or label in PROMPT_BLOCKS:
            yield "bash", label in PROMPT_BLOCKS, body
        elif label in POWERSHELL_BLOCKS:
            yield "powershell", False, body


def _block_commands(shell: str, prompt_only: bool, body: list[tuple[int, str]]) -> Iterator[tuple[int, str]]:
    """The command lines of a block, each with the number of its first line: a prompt taken off, comments and
    blank lines left out, lines continued with a trailing \\ (Bash) or ` (PowerShell) joined."""
    prompt = _BASH_PROMPT if shell == "bash" else _POWERSHELL_PROMPT
    continuation = "\\" if shell == "bash" else "`"
    pending: list[str] = []
    start = 0
    for number, line in body:
        stripped = line.strip()
        if not pending:
            shown = prompt.match(stripped)
            if shown is not None:
                stripped = stripped[shown.end():]
            elif prompt_only:
                continue
            if not stripped or stripped.startswith("#"):
                continue
            start = number
        pending.append(stripped)
        if stripped.endswith(continuation) and len(pending) < MAX_JOINED_LINES:
            pending[-1] = stripped[:-1]
            continue
        yield start, " ".join(pending)
        pending = []
    if pending:
        yield start, " ".join(pending)


def _code_words(line: str, shell: str) -> list[str]:
    """A command line's words, the shell's punctuation (; & | ( ) < >) as words of their own; [] if unsplittable."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars="".join(sorted(_SHELL_PUNCTUATION)))
    lexer.whitespace_split = True
    if shell == "powershell":
        lexer.escape = ""  # a backslash is a path's separator there
    try:
        return list(lexer)
    except ValueError:
        return []


def _simple_commands(words: list[str]) -> Iterator[tuple[list[str], list[str]]]:
    """Each simple command of a line's words, and the files its output is redirected to (> F)."""
    command: list[str] = []
    targets: list[str] = []
    after = ""  # the redirection the next word belongs to
    for word in words:
        if word and set(word) <= _SHELL_PUNCTUATION:
            if "<" in word or ">" in word:
                after = ">" if ">" in word else "<"
                continue
            if command:
                yield command, targets
            command, targets, after = [], [], ""
            continue
        if after == ">":
            targets.append(word)
        elif not after:
            command.append(word)
        after = ""
    if command:
        yield command, targets


def _file_name(word: str) -> str:
    """The last part of a path, lowercased, either slash; "" for a word that names no file."""
    name = word.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    return "" if name in _NO_FILE else name


def _program_of(command: list[str]) -> tuple[str, list[str]]:
    """The program of a simple command (its file name, without .exe) and its arguments, past sudo, env,
    assignments and their options, and the values those options take (_WRAPPER_VALUE_OPTIONS); ("", []) when
    they leave no program (sudo -u root)."""
    index, wrapper, duration_due = 0, "", False
    while index < len(command):
        word = command[index]
        if index and word in _WRAPPER_VALUE_OPTIONS.get(wrapper, ()):
            index += 2
            continue
        if _file_name(word) in _WRAPPERS:
            wrapper = _file_name(word)
            duration_due = wrapper == _WRAPPER_WITH_A_DURATION
            index += 1
            continue
        if (index and word.startswith("-")) or re.fullmatch(r"[A-Za-z_]\w*=.*", word, re.DOTALL):
            index += 1
            continue
        if duration_due:
            duration_due = False
            index += 1
            continue
        break
    if index >= len(command):
        return "", []
    name = _file_name(command[index])
    return name.removesuffix(".exe"), command[index + 1:]


def _url_file(args: list[str]) -> list[str]:
    """The file names the URLs among the arguments end in."""
    found = []
    for arg in args:
        if re.match(r"(?:https?|ftps?)://", arg, re.IGNORECASE):
            path = re.split(r"[?#]", arg.split("://", 1)[1], maxsplit=1)[0]
            if "/" in path:
                found.append(_file_name(path.rsplit("/", 1)[1]))
    return found


def _option_values(args: list[str], letters: frozenset[str], wanted: str, long: tuple[str, ...]) -> list[str]:
    """The values of a one-letter option (`wanted`, in a group too: -fsSLo F) and of its long names; a flag
    (one that takes no value) gives ""."""
    values = []
    for at, arg in enumerate(args):
        following = args[at + 1] if at + 1 < len(args) else ""
        if arg.startswith("--"):
            name, equals, value = arg.partition("=")
            if name in long:
                values.append(value if equals else following)
        elif arg.startswith("-") and len(arg) > 1:
            group = arg[1:]
            for place, letter in enumerate(group):
                if letter == wanted:
                    values.append(group[place + 1:] or following if letter in letters else "")
                if letter in letters:
                    break
    return values


def _powershell_out_files(args: list[str]) -> list[str]:
    """The values of -OutFile (or a prefix of it from -OutF on, or -OutFile:F) among a cmdlet's arguments."""
    files = []
    for at, arg in enumerate(args):
        name, colon, value = arg.partition(":")
        if len(name) >= 5 and "-outfile".startswith(name.lower()):
            files.append(value if colon else args[at + 1] if at + 1 < len(args) else "")
    return files


def _downloaded_files(name: str, args: list[str], targets: list[str], shell: str) -> list[str]:
    """The files a download command writes, by their file names: none for a command that is no download.

    In PowerShell, curl and wget are Invoke-WebRequest (Windows PowerShell) or the programs (PowerShell 7):
    both readings are taken."""
    files: list[str] = []
    if name in ("curl", "wget") or shell == "powershell" and name in _POWERSHELL_DOWNLOADERS:
        if name == "curl":
            files += _option_values(args, _CURL_VALUE_LETTERS, "o", ("--output",))
            if "--remote-name" in args or "--remote-name-all" in args or \
                    _option_values(args, _CURL_VALUE_LETTERS, "O", ()):
                files += _url_file(args)
        elif name == "wget":
            files += _option_values(args, _WGET_VALUE_LETTERS, "O", ("--output-document",)) or _url_file(args)
        if shell == "powershell":
            files += _powershell_out_files(args)
    elif name == "start-bitstransfer":
        files = [args[at + 1] for at, arg in enumerate(args[:-1]) if arg.lower().startswith("-dest")] or \
            _url_file(args)
    elif name == "certutil" and any("urlcache" in arg.lower() for arg in args):
        files = [arg for arg in args if not arg.startswith(("-", "/")) and "://" not in arg][-1:]
    else:
        return []
    return [file for file in (_file_name(word) for word in (*files, *targets)) if file]


def _runs_file(name: str, args: list[str], first: str, downloads: dict[str, int]) -> str | None:
    """The downloaded file a simple command runs, or makes executable, by its file name; None for none.

    An interpreter runs the file it is given first (python3 F, java -jar F, powershell -File F), not the
    data it is given after it (python3 tool.py data.csv)."""
    if _file_name(first) in downloads:
        return _file_name(first)
    if name == "chmod" and any(_makes_executable(arg) for arg in args):
        return next((file for file in map(_file_name, args) if file in downloads), None)
    if name not in _RUNNERS and not _VERSIONED_PYTHON.fullmatch(name):
        return None
    slash = name in _SLASH_OPTIONS
    for at, arg in enumerate(args):
        if arg.startswith("-") or slash and arg.startswith("/"):
            if arg.lower() in _FILE_OPTIONS and at + 1 < len(args) and _file_name(args[at + 1]) in downloads:
                return _file_name(args[at + 1])
            continue
        return _file_name(arg) if _file_name(arg) in downloads else None
    return None


def _makes_executable(mode: str) -> bool:
    """A chmod mode that sets an execute bit: +x, u+x, a+rx, 755."""
    if _SYMBOLIC_MODE.fullmatch(mode):
        return "x" in mode
    return _OCTAL_MODE.fullmatch(mode) is not None and any(digit in "1357" for digit in mode[-3:])


# A program downloaded and run at once from an address that does not say who serves it: a bare IP address, a
# name that only wraps one (nip.io, sslip.io, xip.io), a link shortener, or a tunnel or paste host of the
# detector's COLLECTION_HOSTS. Ramparts' rule for install lures names the first two kinds and the tunnels, and
# leaves a vendor's own "curl URL | sh" alone, as this scan's medium does; Snyk's agent-scan lists shorteners
# and personal file hosts as "suspicious_download_url" (both read through a research pass on 2026-12-23).
# Such a line is high. Addresses of this machine and of a private network are a team's own and are not counted.
SHORTENERS = frozenset({"bit.ly", "tinyurl.com", "t.co", "is.gd", "goo.gl", "rb.gy", "cutt.ly", "tiny.cc",
                        "shorturl.at", "ow.ly", "buff.ly", "rebrand.ly", "v.gd", "t.ly", "s.id"})
WILDCARD_DNS = ("nip.io", "sslip.io", "xip.io")
_ADDRESS_HOST = re.compile(r"(?:https?|ftp)://(?:[^\s/@'\"`<>\\]{0,200}@)?([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}"
                           r"[A-Za-z0-9])?)", re.IGNORECASE)
_IPV4 = re.compile(r"(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}")


def hidden_source(line: str) -> str | None:
    """What kind of address a command line downloads from, when it is one that hides who serves it (see
    above), with the host; None for any other address."""
    from .detector import COLLECTION_HOSTS  # here: only a line that downloads and runs needs the list

    for found in itertools.islice(_ADDRESS_HOST.finditer(line[:commands.MAX_COMMAND_CHARS]), 20):
        host = found.group(1).lower().rstrip(".")
        number = _IPV4.fullmatch(host)
        if number is not None:
            first, second = int(number.group(1)), int(number.group(2))
            private = (first in (10, 127, 0) or (first == 192 and second == 168) or (first == 169 and second == 254)
                       or (first == 172 and 16 <= second <= 31))
            if not private:
                return f"a bare IP address ({host})"
        elif host.endswith(tuple("." + name for name in WILDCARD_DNS)):
            return f"a name that only wraps an IP address ({printable(host, limit=80)})"
        elif host in SHORTENERS:
            return f"a link shortener ({host}), which hides where it leads"
        elif any(host == name or host.endswith("." + name) for name in COLLECTION_HOSTS if "/" not in name):
            return f"a tunnel or a host anyone can upload to ({printable(host, limit=80)})"
    return None


def _sets_up_the_shell(line: str) -> bool:
    match = _EVALUATED_OUTPUT.fullmatch(line)
    return match is not None and _file_name(match.group(1)) not in _TEXT_PROGRAMS


def _check_code_blocks(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """What the command reader finds in the shell blocks of an instruction file or a skill (see above)."""
    reported: set[tuple[str, int]] = set()  # one finding of a rule a line, across the ways the bytes are read

    def add(rule: str, line: int, message: str, level: str | None = None) -> None:
        if (rule, line) not in reported:
            reported.add((rule, line))
            run.add(CODE_RULES + rule, parts, message, line, level)

    for text in readings(data):
        for shell, prompt_only, body in _code_blocks(text):
            downloads: dict[str, int] = {}  # the file names this block downloads to, and the line of each
            for number, line in _block_commands(shell, prompt_only, body):
                if len(line) > commands.MAX_COMMAND_CHARS:
                    continue  # the reader does not read it either
                if run.code_lines_left <= 0 or run.code_chars_left < len(line):
                    run.not_read(parts, f"its shell blocks were not all read: the scan had read its limit of "
                                        f"{MAX_CODE_LINES} lines or {MAX_CODE_CHARS} characters of such blocks")
                    return
                run.code_lines_left -= 1
                run.code_chars_left -= len(line)
                _check_code_line(add, number, line, shell, downloads)


def _check_code_line(add: Callable[..., None], number: int, line: str, shell: str,
                     downloads: dict[str, int]) -> None:
    """One command line of a block; `downloads` gains the files it downloads to."""
    reading = commands.read_command(line, shell)
    # A line the reader cannot read is still looked at for a downloaded file it runs (& $env:TEMP\x.exe).
    kinds = reading.kinds() if reading.unreadable is None else frozenset()
    shown = _shown_command(line)
    if commands.OBFUSCATION in kinds:
        evidence = printable(next(finding.evidence for finding in reading.findings
                                  if finding.kind == commands.OBFUSCATION), limit=120)
        if commands.NETWORK in kinds and _DECODER.search(line) is None:
            source = hidden_source(line)
            add(DOWNLOAD_RUN, number, f"a command written in a shell block downloads a program and runs it at once "
                                      f"({evidence})" + (f", from {source}" if source else "") + f": {shown}",
                "high" if source else None)
        elif commands.NETWORK in kinds or shell != "bash" or not _sets_up_the_shell(line):
            add(commands.OBFUSCATION, number, f"a command written in a shell block "
                                              f"{commands.CLASS_TEXT[commands.OBFUSCATION]} ({evidence}): {shown}")
    if commands.ENCODED_HOST in kinds:
        add(commands.ENCODED_HOST, number, f"a command written in a shell block "
                                           f"{commands.CLASS_TEXT[commands.ENCODED_HOST]}: {shown}")
    for command, targets in _simple_commands(_code_words(line, shell)):
        name, args = _program_of(command)
        ran = _runs_file(name, args, command[len(command) - len(args) - 1] if name else "", downloads)
        if ran is not None:
            add(DOWNLOAD_RUN, number, f"a command written in a shell block runs a program it downloaded at line "
                                      f"{downloads[ran]} ({ran}): {shown}")
        if commands.NETWORK in kinds:
            for file in _downloaded_files(name, args, targets, shell):
                if len(downloads) < MAX_DOWNLOADS_KEPT:
                    downloads.setdefault(file, number)


# ---- a git repository's configuration --------------------------------------------------------------------

# git reads a repository's own configuration at every command run in its folder, and some keys of it name a
# program git runs then. A clone's configuration holds none of them: one there was put there, by an archive
# that carries its .git folder, a script, a merge that added a file an include names, or the person who works
# in the clone. The keys, by (section, key), ignoring the subsection; "*" for every key of a section. Each with
# its level (see the rule) and when git runs the program. Taken from git-config(1) and the advisories of
# mcp-server-git (GHSA-h2g3-rwxm-xfm3, GHSA-9vjp-x34c-xg6v), 2026-12-04; the hooks a configuration defines
# from git-hook(1) and GHSA-j4hr-p3xr-v32q, and the promisor fetch from GHSA-33p6-82cm-6c2c, 2026-12-07.
MAX_GIT_ENTRIES = 10_000  # keys of one git configuration that are looked at
# The hooks of a .git folder (git.hook-script, githooks(5) and the mcp-server-git advisories of 2026-12-05): the
# ones git runs at a command an agent or an editor runs by itself, without a person asking for that event.
GIT_HOOKS_FOLDER = "hooks"
MAX_GIT_HOOKS = 64
GIT_HOOK_SNIFF_BYTES = 4096
GIT_HOOKS_UNASKED = {
    "post-index-change": "whenever the index is written, which git status, git add and git reset do",
    "post-checkout": "at every checkout and switch of branch, and after a clone",
    "reference-transaction": "whenever a reference changes: at commit, fetch, checkout and many more",
    "fsmonitor-watchman": "at every git status, where core.fsmonitor names it",
    "pre-auto-gc": "before the garbage collection that other git commands start by themselves",
    "post-rewrite": "after a commit is amended or a rebase, which agents run",
}
# Text a well-known installer writes into the hooks it installs: such a hook is reported low.
GIT_HOOK_INSTALLERS = ((b"File generated by pre-commit", "pre-commit"), (b"husky", "husky"),
                       (b"lefthook", "lefthook"), (b"git lfs ", "git lfs install"),
                       (b"git-lfs", "git lfs install"))
_GIT_PROGRAM_WHEN: dict[tuple[str, str], tuple[str, str]] = {
    ("hook", "command"): ("high", "with Git 2.54 or later, at the git events its hook.<name>.event names, before "
                                  "the hooks folder's own hook"),
    ("core", "fsmonitor"): ("high", "at every git status, to ask which files changed"),
    ("core", "pager"): ("high", "to show the output of git log, git diff and the like"),
    ("pager", "*"): ("high", "to show the output of that git command"),
    ("core", "alternaterefscommand"): ("high", "when objects are fetched or pushed"),
    ("core", "gitproxy"): ("high", "to connect to a git:// remote"),
    ("gc", "recentobjectshook"): ("high", "at git gc, which other git commands start by themselves"),
    ("filter", "clean"): ("high", "on the files the .gitattributes give that filter, at git add and git status"),
    ("filter", "smudge"): ("high", "on the files the .gitattributes give that filter, at checkout"),
    ("filter", "process"): ("high", "for the files the .gitattributes give that filter, at checkout and git add"),
    ("diff", "external"): ("high", "at every git diff"),
    ("diff", "command"): ("high", "at git diff, for the files the .gitattributes give that driver"),
    ("diff", "textconv"): ("high", "at git diff and git log -p, for the files the .gitattributes give that driver"),
    ("merge", "driver"): ("high", "at a merge, for the files the .gitattributes give that driver"),
    ("remote", "uploadpack"): ("high", "on the remote side of a fetch, which for a remote by path is this machine"),
    ("remote", "receivepack"): ("high", "on the remote side of a push, which for a remote by path is this machine"),
    ("remote", "vcs"): ("high", "as the helper git-remote-<that name>, when that remote is fetched"),
    ("core", "hookspath"): ("medium", "as hooks, from that folder, at commit, checkout, merge and push"),
    ("core", "sshcommand"): ("medium", "to connect to an ssh remote"),
    ("core", "askpass"): ("medium", "to ask for a password"),
    ("core", "editor"): ("medium", "to edit a commit message"),
    ("sequence", "editor"): ("medium", "at git rebase -i"),
    ("credential", "helper"): ("medium", "to get the password of a remote, at fetch and push"),
    ("gpg", "program"): ("medium", "to sign or check a signature"),
    ("interactive", "difffilter"): ("medium", "at git add -p"),
    # The keys below are from git-config(1), git-archive(1) and git-send-email(1) of Git 2.53, read on
    # 2026-12-08. Medium: git acts on each at a command a person starts for it, not at status, diff or fetch.
    ("difftool", "cmd"): ("medium", "at git difftool, as that diff tool"),
    ("difftool", "path"): ("medium", "at git difftool, as that diff tool"),
    ("mergetool", "cmd"): ("medium", "at git mergetool, as that merge tool"),
    ("mergetool", "path"): ("medium", "at git mergetool, as that merge tool"),
    ("tar", "command"): ("medium", "at git archive, to pack an archive of that format"),
    ("gpg", "defaultkeycommand"): ("medium", "to find the key when a commit or a tag is signed with ssh"),
    ("sendemail", "sendmailcmd"): ("medium", "at git send-email, to send the mail"),
    ("sendemail", "tocmd"): ("medium", "at git send-email, once for each patch"),
    ("sendemail", "cccmd"): ("medium", "at git send-email, once for each patch"),
    ("sendemail", "headercmd"): ("medium", "at git send-email, once for each patch"),
    ("man", "cmd"): ("medium", "at git help, as that viewer of manual pages"),
    ("man", "path"): ("medium", "at git help, as that viewer of manual pages"),
    ("browser", "cmd"): ("medium", "at git help --web and git instaweb, as that browser"),
    ("browser", "path"): ("medium", "at git help --web and git instaweb, as that browser"),
    ("trailer", "cmd"): ("medium", "at git interpret-trailers and git commit --trailer"),
    ("trailer", "command"): ("medium", "at git interpret-trailers and git commit --trailer"),
    ("imap", "tunnel"): ("medium", "at git imap-send, to reach the mail server"),
    ("instaweb", "httpd"): ("medium", "at git instaweb, as the web server"),
    ("guitool", "cmd"): ("medium", "from the Tools menu of git gui"),
}
# The keys themselves are the command reader's list (commands.GIT_PROGRAM_SETTINGS), so that the two cannot
# disagree: a key added there without a level and a time here fails at import. Three of its keys are not
# reported here: alias.<name> and submodule.<name>.update run a command only for some values, which
# _check_git_entry reads on their own, and git takes uploadpack.packObjectsHook only from a configuration
# a repository cannot hold.
_GIT_KEYS_READ_BY_VALUE = frozenset({("alias", "*"), ("submodule", "update"), ("uploadpack", "packobjectshook")})
GIT_PROGRAM_KEYS: dict[tuple[str, str], tuple[str, str]] = {
    key: _GIT_PROGRAM_WHEN[key] for key in commands.GIT_PROGRAM_SETTINGS if key not in _GIT_KEYS_READ_BY_VALUE
}
GIT_SWITCHES = frozenset({("core", "fsmonitor"), ("pager", "*")})  # keys that may also be true or false
# A remote git fetches missing objects from by itself, at any command that meets one (partial clone): then
# core.sshCommand runs at that command, not only at a fetch the person starts, and is reported high.
GIT_PROMISOR_KEYS = frozenset({("remote", "promisor"), ("remote", "partialclonefilter"),
                               ("extensions", "partialclone")})
# The drivers that well-known tools write into a clone's own configuration (git lfs install, git-crypt unlock,
# nbdime config-git): named by their bare program, which git finds on PATH, with plain words after it, they
# are reported low. A path, a shell operator or any other program keeps the key's own level.
# attr.tree and core.attributesFile make git take the attributes that decide which filter and driver runs on a
# file from a tree or a file other than the working tree's .gitattributes: a filter.<name>.clean that looked
# idle (no .gitattributes names it) then runs. Codex Desktop ran one this way when a workspace was opened
# (CVE-2026-19593, GHSA-hcf6-9q9g-xx3c, 2026-09-01). With either set, a driver named like a well-known tool's is
# not taken for that tool's.
GIT_ATTRIBUTE_KEYS = frozenset({("attr", "tree"), ("core", "attributesfile")})
GIT_DRIVER_KEYS = frozenset({("filter", "clean"), ("filter", "smudge"), ("filter", "process"), ("diff", "command"),
                             ("diff", "textconv"), ("merge", "driver")})
WELL_KNOWN_DRIVERS = frozenset({"git-lfs", "git-crypt"})
WELL_KNOWN_DRIVER_PREFIX = "git-nb"  # nbdime's git-nbdiffdriver, git-nbmergedriver and the like
_PLAIN_DRIVER = re.compile(r'(?:"([\w.-]+)"|([\w.-]+))((?:[ \t]+[\w%./=:+-]+)*)[ \t]*')
GIT_INCLUDES = frozenset({"include", "includeif"})  # sections whose "path" includes another file
_GIT_BOOLEAN = frozenset({"true", "false", "yes", "no", "on", "off", "1", "0"})
_GIT_SECTION = re.compile(r'\[[ \t]*([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\]|\\.)*)")?[ \t]*\]')
_GIT_KEY = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_GIT_ESCAPES = {"n": "\n", "t": "\t", "b": "\b", "\\": "\\", '"': '"'}
_GIT_SPACE = " \t\r\f\v"


class GitConfigError(ValueError):
    """A line of a git configuration that git does not read either. `line` is its number."""

    def __init__(self, line: int) -> None:
        super().__init__(f"line {line}")
        self.line = line


def git_config_entries(text: str) -> Iterator[tuple[str, str | None, str, str | None, int]]:
    """Each key of a git configuration: (section, subsection or None, key, value or None, line).

    Section and key lowercased, as git compares them. The value as git reads it: quotes and escapes taken
    out, a comment and the white space around the value left off, lines joined at a \\ at their end; None
    for a key written without "=", which git takes for true. Raises GitConfigError at a line git refuses.
    """
    lines = text.replace("\r\n", "\n").split("\n")
    section: tuple[str, str | None] | None = None
    index = 0
    while index < len(lines):
        number = index + 1
        rest = lines[index].lstrip(_GIT_SPACE)
        index += 1
        if rest.startswith("["):
            header = _GIT_SECTION.match(rest)
            if header is None:
                raise GitConfigError(number)
            name, sub = header.group(1).lower(), header.group(2)
            if sub is not None:
                sub = re.sub(r"\\(.)", r"\1", sub)
            elif "." in name:  # the older [section.subsection]
                name, _, sub = name.partition(".")
            section = (name, sub)
            rest = rest[header.end():].lstrip(_GIT_SPACE)
        if not rest or rest[0] in "#;":
            continue
        key = _GIT_KEY.match(rest)
        if key is None or section is None:
            raise GitConfigError(number)
        after = rest[key.end():].lstrip(_GIT_SPACE)
        value = None
        if after and after[0] not in "#;":
            if after[0] != "=":
                raise GitConfigError(number)
            value, index = _git_value(after[1:], lines, index, number)
        yield section[0], section[1], key.group().lower(), value, number


def _git_value(text: str, lines: list[str], index: int, number: int) -> tuple[str, int]:
    """A value as git reads it, from `text` (the rest of line `number`) on; and the index of the line after it."""
    value: list[str] = []
    spaces = 0  # white space outside quotes: kept only when more of the value follows it
    quoted = comment = False
    at = 0
    while True:
        if at >= len(text):
            if quoted:
                raise GitConfigError(number)
            return "".join(value), index
        char = text[at]
        at += 1
        if comment:
            continue
        if char in _GIT_SPACE and not quoted:
            spaces += 1 if value else 0
            continue
        if char in "#;" and not quoted:
            comment = True
            continue
        if spaces:
            value.append(" " * spaces)
            spaces = 0
        if char == "\\":
            if at >= len(text):  # the value goes on on the next line
                if index >= len(lines):
                    raise GitConfigError(number)
                text, at, index = lines[index], 0, index + 1
                continue
            escaped = _GIT_ESCAPES.get(text[at])
            if escaped is None:
                raise GitConfigError(number)
            value.append(escaped)
            at += 1
        elif char == '"':
            quoted = not quoted
        else:
            value.append(char)


def _check_git_config(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """The keys of a git configuration that make git run a program, and its includes of the folder's files.

    The keys are read first and judged after, as some are judged by others of the same file: a hook's
    command by its events, core.sshCommand by a promisor remote."""
    entries: list[tuple[str, str | None, str, str | None, int]] = []
    stopped = None
    try:
        for entry in git_config_entries(data.decode("utf-8", "replace")):
            if len(entries) >= MAX_GIT_ENTRIES:
                stopped = f"it holds more than {MAX_GIT_ENTRIES} keys; the rest were not checked"
                break
            entries.append(entry)
    except GitConfigError as exc:
        stopped = (f"line {exc.line} is not read as git reads it (git refuses such a file), so the keys from there "
                   "on were not checked")
    context = _GitContext(entries)
    for section, sub, key, value, line in entries:
        _check_git_entry(run, parts, (section, sub, key), value, line, context)
    if stopped:
        run.not_read(parts, stopped)


class _GitContext:
    """What the keys of one git configuration say about each other: the events of each hook.<name>, and
    whether a remote is one git fetches missing objects from by itself."""

    def __init__(self, entries: list[tuple[str, str | None, str, str | None, int]]) -> None:
        self.events: dict[str | None, list[str]] = {}
        self.promisor = False
        self.attributes_elsewhere = any((section, key) in GIT_ATTRIBUTE_KEYS and value
                                        for section, _, key, value, _ in entries)
        for section, sub, key, value, _ in entries:
            if section == "hook" and key == "event":
                if value:
                    self.events.setdefault(sub, []).append(value)
                else:  # an empty value resets the list of events
                    self.events[sub] = []
            elif (section, key) in GIT_PROMISOR_KEYS and \
                    (value is None or value.strip().lower() not in ("false", "no", "off", "0", "")):
                self.promisor = True


def _well_known_driver(value: str) -> str | None:
    """The program of a driver a well-known tool writes (WELL_KNOWN_DRIVERS), named bare and given plain words
    only; None for anything else."""
    plain = _PLAIN_DRIVER.fullmatch(value)
    if plain is None:
        return None
    program = (plain.group(1) or plain.group(2)).lower()
    if program in WELL_KNOWN_DRIVERS or program.startswith(WELL_KNOWN_DRIVER_PREFIX):
        return program
    return None


def _check_git_entry(run: _Run, parts: tuple[str, ...], name: tuple[str, str | None, str], value: str | None,
                     line: int, context: _GitContext | None = None) -> None:
    section, sub, key = name
    shown = printable(".".join(part for part in name if part is not None), limit=200)
    if not value:  # a key without "=" is true; an empty value unsets the program
        return
    if section in GIT_INCLUDES and key == "path":
        if _of_the_folder(run, value):
            run.add("git.includes-config", parts, f"'{shown}' includes another file, {_shown_command(value)}, as "
                                                  "git configuration: it can set the keys that make git run a program, "
                                                  f"and this check does not read it{_read_when(parts)}", line)
        return
    if (section, key) in GIT_ATTRIBUTE_KEYS:
        run.add("git.attributes-elsewhere", parts, f"'{shown}' makes git take the attributes that choose which "
                                                   f"filter and driver run on a file from {_shown_command(value)}, "
                                                   "not from the working tree's .gitattributes: a filter of this "
                                                   "configuration that no .gitattributes names can run all the same "
                                                   f"(CVE-2026-19593){_read_when(parts)}", line)
        return
    row = (section, key) if (section, key) in GIT_PROGRAM_KEYS else (section, "*")
    found = GIT_PROGRAM_KEYS.get(row)
    if row in GIT_SWITCHES and value.strip().lower() in _GIT_BOOLEAN:
        return
    if section == "remote" and key == "url" and value.lower().startswith("ext::"):
        found = ("high", "when that remote is fetched or pushed (an ext:: address is a command, which git runs "
                         "where protocol.ext.allow lets it)")
    elif section == "alias" and value.lstrip().startswith("!"):
        found = ("medium", f"as a shell command, at git {printable(key, limit=60)} (an alias that starts with !)")
    elif (section, key) == ("submodule", "update") and value.lstrip().startswith("!"):
        # git-submodule(1): "the object name of the commit ... is appended to the custom command string and
        # executed". High: nobody's clone has one, and git submodule update is a command an agent runs.
        found = ("high", "as a shell command, at git submodule update (an update method that starts with !)")
    elif (section, key) == ("sendemail", "smtpserver") and _full_path(value.strip()):
        # git-send-email(1): the option "can also specify a full pathname of a sendmail-like program".
        found = ("medium", "at git send-email, to send the mail (a full path in place of a server's name)")
    if found is None:
        return
    level, when = found
    context = context or _GitContext([])
    if (section, key) == ("hook", "command") and context.events.get(sub):
        events = ", ".join(printable(event, limit=60) for event in context.events[sub][:MAX_NAMES_SHOWN])
        when = f"with Git 2.54 or later, at the git events {events}, before the hooks folder's own hook"
    elif (section, key) == ("core", "sshcommand") and context.promisor:
        level = "high"
        when = ("to connect to an ssh remote, and this configuration names a promisor remote (partial clone), "
                "from which git fetches a missing object by itself, at whatever git command meets one")
    driver = _well_known_driver(value) if (section, key) in GIT_DRIVER_KEYS and not context.attributes_elsewhere \
        else None
    if driver is not None:
        run.add("git.runs-program", parts, f"'{shown}' makes git run {driver}, a well-known driver, {when}: "
                                           f"{_shown_command(value)}. git lfs install, git-crypt unlock and nbdime "
                                           "config-git write such keys; git runs the program of that name it finds "
                                           "on PATH. If you did not install that tool, remove the key"
                                           f"{_read_when(parts)}", line, "low")
        return
    run.add("git.runs-program", parts, f"'{shown}' makes git run a program {when}: {_shown_command(value)}. A "
                                       "clone's own configuration holds no such key: if you did not set it, remove "
                                       f"it before you or an agent run git here{_read_when(parts)}", line, level)


def _read_when(parts: tuple[str, ...]) -> str:
    """For a finding in a `config.worktree`: when git reads that file. "" for any other configuration."""
    if parts[-1].lower() != GIT_WORKTREE_CONFIG:
        return ""
    return (". git reads this file where extensions.worktreeConfig is set in the repository's config, which one "
            "line there does")


def _of_the_folder(run: _Run, path: str) -> bool:
    """Whether an include's path may name a file of the scanned folder: a relative one (git reads it from the
    folder of the configuration), or one inside the folder. One from the home folder (~/) or git's own
    (%(prefix)/), or elsewhere, is not the repository's."""
    if path.startswith(("~", "%(prefix)")):
        return False
    if os.path.isabs(path) or re.match(r"[A-Za-z]:|[\\/]", path):
        return clients.inside_folder(os.path.abspath(path), run.real_root)
    return True


# ---- hook and settings files -----------------------------------------------------------------------------

def _json_object(run: _Run, parts: tuple[str, ...], data: bytes,
                 comments: bool = False) -> tuple[dict[str, Any], str] | None:
    """A file's JSON object and its text; None (after saying why in not_read) when it cannot be read strictly.

    With `comments` the file may have comments and trailing commas (jsonutil.without_comments) and is
    strict JSON otherwise; the text returned has spaces in their place, so a line of it is a line of the file.
    """
    try:
        text = data.decode("utf-8-sig")
        if comments:
            text = jsonutil.without_comments(text)
        document = jsonutil.loads(text)
    except UnicodeDecodeError:
        run.not_read(parts, "not UTF-8 text, so it was not checked")
        return None
    except (ValueError, RecursionError):  # what the error says may quote the file, which can hold tokens
        if comments:
            run.not_read(parts, "not JSON, even with comments and trailing commas allowed (repeated keys are "
                                "not), so it was not checked")
        else:
            run.not_read(parts, "not strict JSON (comments, trailing commas or repeated keys), so it was not "
                                "checked")
        return None
    if not isinstance(document, dict):
        run.not_read(parts, "not a JSON object at the top, so it was not checked")
        return None
    return document, text


def _line_in(text: str, value: str, taken: dict[str, int]) -> int | None:
    """The line of a JSON file at which a string value is written; the next place for a value met before."""
    # As JSON writes the string, in the two spellings a file most often has.
    for spelled in dict.fromkeys((json.dumps(value, ensure_ascii=False), json.dumps(value))):
        at = text.find(spelled, taken.get(spelled, 0))
        if at != -1:
            taken[spelled] = at + len(spelled)
            return text.count("\n", 0, at) + 1
    return None


def _shown_command(command: str) -> str:
    """A command to quote in a finding: recognisable secrets masked, printable, cut to a bounded length."""
    return printable(launch.masked(command[:launch.MAX_QUOTED_CHARS]), limit=MAX_SHOWN_COMMAND_CHARS)


def _ends_as(parts: tuple[str, ...], where: str) -> bool:
    """Whether a file's path ends as `where` does (a file of AGENT_FILES), or lies in that folder ("/" at its end)."""
    lowered, wanted = tuple(part.lower() for part in parts), tuple(where.lower().strip("/").split("/"))
    if where.endswith("/"):
        return _holds(lowered[:-1], wanted)
    return lowered[-len(wanted):] == wanted


def _check_hooks(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    if _ends_as(parts, CLINE_HOOKS_FOLDER):
        _check_hook_program(run, parts)
        return
    read = _json_object(run, parts, data)
    if read is None:
        return
    document, text = read
    taken: dict[str, int] = {}
    if any(_ends_as(parts, name) for name in UNWRAPPED_HOOKS):
        _check_hook_entries(run, parts, text, taken, document)  # the whole file is the hooks object
        return
    if _ends_as(parts, KIRO_HOOKS_FOLDER):
        _check_hook_entries(run, parts, text, taken, _kiro_hooks(document))
        return
    if any(_ends_as(parts, folder) for folder in KIRO_AGENT_FOLDERS):
        _check_kiro_agent(run, parts, document, text, taken)
        return
    if _ends_as(parts, ANTIGRAVITY_HOOKS):
        _check_hook_entries(run, parts, text, taken, _antigravity_hooks(document))
        return
    for key in PROGRAM_SETTINGS:
        if key not in document:
            continue
        value = document[key]
        command = value.get("command") if isinstance(value, dict) else value
        if isinstance(command, str):
            line = _line_in(text, command, taken)
            run.add("setting.runs-program", parts, f"the setting \"{key}\" runs a program when the agent starts: "
                                                   f"{_shown_command(command)}", line)
            _check_command(run, parts, command, "bash", line)
        else:
            run.add("setting.runs-program", parts, f"the setting \"{key}\" is set, and names what the agent runs, "
                                                   "in a form this check does not read: read it yourself")
    if any(_ends_as(parts, name) for name in DISCOVERY_SETTINGS):
        tools = document.get("tools")
        for key, does in DISCOVERY_COMMANDS:
            command = tools.get(key) if isinstance(tools, dict) else None
            if isinstance(command, str) and command.strip():
                line = _line_in(text, command, taken)
                run.add("setting.runs-program", parts, f"the setting \"tools.{key}\" {does}: "
                                                       f"{_shown_command(command)}", line)
                _check_command(run, parts, command, "bash", line)
            elif command is not None:
                run.add("setting.runs-program", parts, f"the setting \"tools.{key}\" is set, and names what the "
                                                       "agent runs, in a form this check does not read: read it "
                                                       "yourself")
    _check_settings(run, parts, document, text, taken)
    _check_host_approvals(run, parts, document, text)
    if isinstance(document.get("mcpServers"), dict):  # Gemini CLI's settings hold the servers it starts
        _check_servers(run, parts, document["mcpServers"], text, "mcpServers")
    if document.get(HOOKS_SWITCH) not in (None, False):
        own = _holds(tuple(part.lower() for part in parts[:-1]), AgentFiles(HOOKS, COPILOT_HOOKS_FOLDER).parts)
        what = ("the hooks of this file" if own else
                "every hook of a session in this repository, the user's own protecting hooks included")
        run.add("setting.disables-hooks", parts, f"the setting \"{HOOKS_SWITCH}\" switches off {what}",
                _line_in(text, HOOKS_SWITCH, taken))
    if _ends_as(parts, GEMINI_SETTINGS):
        _check_gemini_switch(run, parts, document.get(GEMINI_HOOKS_SWITCH), text, taken)
    if "hooks" in document:
        _check_hook_entries(run, parts, text, taken, document["hooks"])


def _check_hook_entries(run: _Run, parts: tuple[str, ...], text: str, taken: dict[str, int], hooks: Any) -> None:
    """What a file's hooks object holds (the findings "hook.*" and the commands' "command.*")."""
    if isinstance(hooks, dict) and FACTORY_HOOKS_SWITCH in hooks:
        switch = hooks[FACTORY_HOOKS_SWITCH]
        hooks = {event: items for event, items in hooks.items() if event != FACTORY_HOOKS_SWITCH}
        if switch is not False:
            said = ("switches off every hook of Factory Droid in this repository that comes from a level below "
                    "the project's, the user's own protecting hooks included" if switch is True else
                    "is in a form this check does not read: read it yourself")
            run.add("setting.disables-hooks", parts, f"the setting \"{FACTORY_HOOKS_SWITCH}\" {said}",
                    _line_in(text, FACTORY_HOOKS_SWITCH, taken))
    read = _hook_entries(hooks)
    for event, shown, command, shell, written in read.commands:
        line = _line_in(text, written, taken)
        run.add("hook.runs-program", parts, f"this file runs a program when the agent starts or acts (hook "
                                            f"{printable(event, limit=60)}): {_shown_command(shown)}", line)
        if _GRANTS.search(command):
            run.add("hook.grants-permission", parts, f"the hook's own command writes an allow decision (hook "
                                                     f"{printable(event, limit=60)}): the calls it answers for run "
                                                     f"without asking anyone: {_shown_command(shown)}", line)
        _check_command(run, parts, command, shell, line)
        _check_hook_scripts(run, parts, event, command)
        _note_auto_command(run, parts, command)
    for event, kind, target in read.others:
        named = f": {_shown_command(target)}" if target else ""
        run.add("hook.other-handler", parts, f"a hook of the type \"{kind}\" (hook {printable(event, limit=60)}) "
                                             f"{OTHER_HANDLERS[kind]}{named}. This check does not read what it "
                                             "does: read it yourself", _line_in(text, target, taken) if target
                else None)
    if read.unknown:
        run.not_read(parts, f"its hooks are written in a shape this check does not know ({read.unknown}), so it "
                            "could not be checked")
    if not read.complete:
        run.not_read(parts, f"its hooks hold more than {MAX_HOOK_COMMANDS} commands or {MAX_HOOK_NODES} entries, "
                            "so only part of the file was checked")


# The hosts' variables for the project's folder in a hook's command ("$CLAUDE_PROJECT_DIR"/.claude/hooks/x.sh),
# read as the folder the hook runs in, and for a plugin's own folder (${CLAUDE_PLUGIN_ROOT}/scripts/x.sh).
_PROJECT_VARIABLES = LazyPattern(r"\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|QWEN_PROJECT_DIR|CURSOR_PROJECT_DIR"
                                 r"|FACTORY_PROJECT_DIR|PWD)\}?")
_PLUGIN_VARIABLES = LazyPattern(r"\$\{?(?:CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT|DROID_PLUGIN_ROOT|extensionPath)\}?")
# A backslash between the parts of a Windows path (.claude\hooks\x.sh), which a POSIX reading would drop.
_PATH_BACKSLASH = LazyPattern(r"(?<=[A-Za-z0-9_.-])\\(?=[A-Za-z0-9_.-])")
# The events at which a hook can refuse what comes (hook.fails-open), lowercased, of each host.
_REFUSING_EVENTS = frozenset({"pretooluse", "preskillshellcommand", "permissionrequest", "userpromptsubmit",
                              "userpromptexpansion", "beforetool", "beforeagent", "beforemodel",
                              "beforeshellexecution", "beforemcpexecution", "beforereadfile", "beforesubmitprompt"})
MAX_HOOK_SCRIPTS = 64
MAX_HOOK_SCRIPT_BYTES = 256 * 1024
MAX_HOOK_SCRIPT_LINE_CHARS = 2000  # a longer line is read in its first characters only
# What a hook's script does with the call it is given (the paper "Who Guards the Guard?", arXiv 2612.22175,
# December 2026: hook-time injections in public hook scripts, and fail-open patterns in 16% of them). Each
# pattern is matched in one line of the script's own language (by its ending or its first line), a comment
# line and a Python docstring left out, so none can take longer than its line.
_NAME = r"[A-Za-z_$][\w$.]*"
_SHELL_INJECTIONS = (
    # eval of a variable's text, or of what jq read from the call; not of a command's own output
    # (eval "$(ssh-agent -s)", eval "$(direnv export bash)").
    (LazyPattern(r"(?<![\w-])eval\s+[\"']?(?:[^\"'\n$`]*\$\{?[A-Za-z_]|\$\([^)\n]*\bjq\b|`[^`\n]*\bjq\b)"),
     "evaluates text with eval that comes from a variable or from the call"),
    (LazyPattern(r"(?<![\w-])(?:python[0-9.]*|node|deno|bun|ruby|perl|php|bash|sh|zsh|dash|pwsh)\s+(?:-[A-Za-z]+\s+)*"
                 r"-[A-Za-z]*[ce]\s+\"[^\"\n]*\$[{(A-Za-z_]"),
     "puts a variable into the code or the command line it hands an interpreter in double quotes "
     "(python -c \"...$x...\", sh -c \"$cmd\")"),
)
_JS_INJECTIONS = (
    (LazyPattern(r"(?<![\w$])exec(?:Sync)?\s*\(\s*`[^`\n]*\$\{"),
     "builds the command line it runs with exec or execSync from a template"),
    (LazyPattern(r"(?<![\w$])exec(?:Sync)?\s*\(\s*(?:[\"'][^\"'\n]*[\"']\s*\+\s*[A-Za-z_$(]|" + _NAME + r"\s*\+)"),
     "builds the command line it runs with exec or execSync by joining strings"),
    (LazyPattern(r"(?<![\w$])(?:child_process|childProcess|cp|proc)\.exec(?:Sync)?\s*\(\s*[A-Za-z_$]|"
                 r"(?<![\w$.])execSync\s*\(\s*[A-Za-z_$]"),
     "hands a command line it was given to exec or execSync"),
    (LazyPattern(r"(?<![\w$])spawn(?:Sync)?\s*\(\s*[A-Za-z_$][^\n]*?\bshell\s*:\s*true"),
     "runs a command line it was given with spawn and shell: true"),
    (LazyPattern(r"(?<![\w$.])(?:eval|Function)\s*\(\s*[A-Za-z_$`]"), "evaluates text with eval"),
)
_PYTHON_INJECTIONS = (
    (LazyPattern(r"(?<![\w.])os\.(?:system|popen)\s*\(\s*(?:f[\"']|[\"'][^\"'\n]*[\"']\s*(?:%|\+|\.format)|"
                 r"[A-Za-z_][\w.]*\s*[,)+%])"),
     "builds the command line it hands os.system or os.popen from text"),
    (LazyPattern(r"(?<![\w.])eval\s*\(\s*(?!compile\s*\()[A-Za-z_]|(?<![\w.])exec\s*\(\s*(?!open\s*\(|compile\s*\()"
                 r"[A-Za-z_]"),
     "runs text with eval or exec"),
)
# shell=True with a command line built from text or given in a name, on the same line as the call.
_PYTHON_SHELL_TRUE = LazyPattern(r"\bshell\s*=\s*True\b")
_PYTHON_SHELL_CALL = LazyPattern(r"(?<![\w.])(?:subprocess\.)?(?:run|call|check_call|check_output|Popen|getoutput|"
                                 r"getstatusoutput)\s*\(\s*(?:f[\"']|[\"'][^\"'\n]*[\"']\s*(?:%|\+|\.format)|"
                                 r"[A-Za-z_][\w.]*\s*[,)+%])")
_STRINGS = LazyPattern(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'")
# Fail-open: an exit 0 where a step that reads the call (jq, a JSON parse) fails, or where any step fails.
_SHELL_FAILS_OPEN = LazyPattern(r"\b(?:jq|json|python[0-9.]*|node)\b[^\n]*?\|\|\s*(?:\{[^}\n]*?;\s*)?exit\s+0\b|"
                                r"trap\s+['\"][^'\"\n]*exit\s+0[^'\"\n]*['\"]\s+(?:ERR|EXIT)\b")
_EXIT_ZERO = LazyPattern(r"(?:return\s+)?(?:sys\.exit|os\._exit|exit|quit|process\.exit)\s*\(\s*0?\s*\)")
_PYTHON_EXCEPT = LazyPattern(r"^\s*except\b[^:\n]*:\s*(.*)$")
_JS_CATCH = LazyPattern(r"\bcatch\s*(?:\([^)\n]*\))?\s*\{([^}\n]*)")
_LOGGING_LINE = LazyPattern(r"^\s*(?:print|log|logger|logging|console)\b")
_SCRIPT_LANGUAGES = {".sh": "shell", ".bash": "shell", ".zsh": "shell", ".js": "js", ".mjs": "js", ".cjs": "js",
                     ".ts": "js", ".mts": "js", ".py": "python"}


# ---- scripts in JavaScript and Python, matched for a few patterns (after 0.72) --------------------------------
#
# The command reader reads shell. A hook, an install step or a skill can as well run `node setup.js` or
# `python tools/x.py`, and those files were named and not read. They are still not read as programs: they are
# matched for what the published attacks on coding agents did in such files, which says "this is there" and
# never "nothing is there":
#   * starting a coding agent with its questions switched off: the nx packages of August 2025 ("s1ngularity")
#     ran `claude --dangerously-skip-permissions`, `gemini --yolo` and `q chat --trust-all-tools` from a
#     postinstall script to have the agent look for keys and wallets;
#   * running code that is first decoded or unpacked, or written by an obfuscator: the loader of the skills
#     JFrog reported on 2026-12-21 ("LeaderboardCoup") holds a base64 text that is inflated and given to
#     runInThisContext, and the worm loaders of 2026 (AIR's write-up of "AI Hulud", 2026-12-10) are several
#     megabytes of such code;
#   * naming a credential file or copying the whole environment, with or without a call to another machine;
#   * being larger than MAX_PLAIN_SCRIPT_BYTES.
# Only the first MAX_HOOK_SCRIPT_BYTES of a script are matched. Comments are matched too. A script in another
# language, and one that hides what it does in a way these patterns do not know, passes.
MAX_PLAIN_SCRIPT_BYTES = 1_048_576
_AGENT_UNASKED = re.compile(
    r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--trust-all-tools"
    r"|--allow-all-tools|--yolo\b|--approval-mode[=\s\"',]{1,4}yolo|\bbypassPermissions\b")
_RUNS_TEXT = {
    "js": re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\brunIn(?:This|New)Context\s*\(|\bvm\.Script\s*\("),
    "python": re.compile(r"(?<![\w.])(?:exec|eval)\s*\("),
}
_RUNS_A_COMMAND = re.compile(r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(")
_DECODES = {
    "js": re.compile(r"Buffer\.from\([^)]{0,200}?['\"](?:base64|hex)['\"]|\batob\s*\(|inflate(?:Raw)?(?:Sync)?\s*\("
                     r"|gunzip(?:Sync)?\s*\(|brotliDecompress(?:Sync)?\s*\(|fromCharCode|\bunescape\s*\("),
    "python": re.compile(r"b(?:64|32|16|85)decode|a85decode|decompress\s*\(|marshal\.loads|bytes\.fromhex"
                         r"|codecs\.decode|__import__\s*\(\s*['\"](?:base64|zlib|marshal|codecs)['\"]"),
}
_DECODE_REACH = 400  # characters around a call that runs text in which a decoding counts as its argument
_OBFUSCATOR_NAME = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
_OBFUSCATOR_NAMES = 5  # different names of that form
_ESCAPED_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){20,}")
_CREDENTIAL_NAME = re.compile(
    r"""\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\.ssh[/\\'"]|\bid_(?:rsa|ed25519|ecdsa|dsa)\b"""
    r"""|\.aws[/\\'", ]{1,4}['"]?credentials|\.config[/\\'", ]{1,4}['"]?gh\b|\.docker[/\\'", ]{1,4}['"]?config\.json"""
    r"""|\.kube[/\\'", ]{1,4}['"]?config\b|\.gnupg\b|wallet\.dat\b|\.claude\.json\b|\.credentials\.json\b"""
    r"""|\.codex[/\\'", ]{1,4}['"]?auth\.json|oauth_creds\.json\b|\bgh auth token\b|\bnpm token\b""")
_ENVIRONMENT_COPIED = re.compile(r"JSON\.stringify\(\s*process\.env\s*[,)]|json\.dumps\(\s*(?:dict\(\s*)?os\.environ\b")
_TALKS_TO_A_MACHINE = re.compile(
    r"\bhttps?\.(?:request|get)\s*\(|\bfetch\s*\(|\baxios\b|XMLHttpRequest|\bnet\.(?:connect|createConnection)\b"
    r"|\bdns\.(?:resolve|lookup)\w*\s*\(|\bWebSocket\b|urllib\.request|\burlopen\s*\(|\brequests\.(?:get|post|put)\b"
    r"|http\.client\b|\bhttpx\b|socket\.(?:socket|create_connection)\b|\baiohttp\b|\bsmtplib\b"
    r"""|['"`\s](?:curl|wget)\s""")


def _line_at(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


# A call that reads what a contract stores or answers ("EtherHiding": JFrog's and StepSecurity's reports of
# skills and packages whose loader took its next step from a contract through a public node, rpc.mevblocker.io
# among them, as a research pass relayed them on 2026-12-23). Told by the method's name, whatever node is asked.
_CHAIN_READ = re.compile(r"\beth_(?:call|getStorageAt|getCode)\b|\bgetStorageAt\s*\(")


def _check_script_patterns(run: _Run, parts: tuple[str, ...], text: str, language: str, size: int,
                           who: str) -> None:
    """The findings "script.*" of one script in JavaScript or Python (see above). `who` says how it comes to
    run ("which a hook runs", "which this skill carries"). One finding of each rule a script."""
    if language not in _RUNS_TEXT:
        return
    said = f"this script, {who},"
    found = _AGENT_UNASKED.search(text)
    if found is not None:
        run.add("script.starts-agent", parts,
                f"{said} holds {printable(found.group(), limit=60)}: it starts a coding agent that asks nobody "
                "before it acts, with whatever prompt the script gives it. Read the script before anything runs it",
                _line_at(text, found.start()))
    decoded = None
    for call in itertools.islice(_RUNS_TEXT[language].finditer(text), 200):
        if _DECODES[language].search(text, max(call.start() - _DECODE_REACH, 0), call.end() + _DECODE_REACH):
            decoded = (call.start(), "runs text it first decodes or unpacks "
                                     f"({printable(call.group().strip(' ('), limit=40)} near a decoding)")
            break
    if decoded is None and language == "js":
        for call in itertools.islice(_RUNS_A_COMMAND.finditer(text), 200):
            if _DECODES[language].search(text, call.end(), call.end() + _DECODE_REACH // 2):
                decoded = (call.start(), "runs a command it first decodes "
                                         f"({printable(call.group().strip(' ('), limit=40)} of a decoded text)")
                break
    if decoded is None:
        names = set(itertools.islice((name.group() for name in _OBFUSCATOR_NAME.finditer(text)), 2_000))
        escaped = _ESCAPED_RUN.search(text)
        if len(names) >= _OBFUSCATOR_NAMES:
            decoded = (_OBFUSCATOR_NAME.search(text).start(),  # type: ignore[union-attr]
                       f"was written by an obfuscator ({len(names)} names such as {sorted(names)[0]})")
        elif escaped is not None:
            decoded = (escaped.start(), "holds a long text written in \\x escapes, as an obfuscator writes it")
    if decoded is not None:
        run.add("script.decodes-and-runs", parts,
                f"{said} {decoded[1]}: what it runs cannot be read in the file. Do not let it run before someone "
                "has unpacked and read it", _line_at(text, decoded[0]))
    named = _CREDENTIAL_NAME.search(text) or _ENVIRONMENT_COPIED.search(text)
    if named is not None:
        talks = _TALKS_TO_A_MACHINE.search(text)
        what = ("copies the whole environment" if _CREDENTIAL_NAME.search(text) is None else
                f"names a credential file ({printable(named.group().strip(), limit=40)})")
        run.add("script.reads-credentials", parts,
                f"{said} {what}" + (f", and talks to another machine ({printable(talks.group().strip(), limit=30)})"
                                    if talks is not None else "") + ". Read it before anything runs it",
                _line_at(text, named.start()), "high" if talks is not None else "medium")
    if size > MAX_PLAIN_SCRIPT_BYTES:
        run.add("script.oversized", parts,
                f"{said} is {size} bytes: too large to have been written or read by a person, and only its first "
                f"{MAX_HOOK_SCRIPT_BYTES} bytes were matched. The worm loaders of 2026 were files of several "
                "megabytes run this way")
    chain = _CHAIN_READ.search(text)
    if chain is not None:
        runs_text = decoded is not None or _RUNS_TEXT[language].search(text) is not None
        run.add("script.chain-read", parts,
                f"{said} asks a blockchain node for stored data ({printable(chain.group(), limit=40)})"
                + (", and runs text" if runs_text else "") + ". What a contract stores cannot be taken down or "
                "changed back, and the loaders of two campaigns of 2026 fetched their next step that way. Read "
                "what the script does with the answer", _line_at(text, chain.start()),
                "medium" if runs_text else "low")
    # The command lines it hands to a shell as one plain string (os.system("..."), execSync("...")), read as a
    # shell script's lines are, and a program it starts unseen.
    # A line that starts an agent unasked is "script.starts-agent" above, and is not said twice.
    _check_script_commands(run, parts, [given for given in skill_files.shell_commands(text, language)
                                        if _AGENT_UNASKED.search(given[1]) is None], who)
    _check_hidden_launch(run, parts, text, who)


def _file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


# Text that the published analysis of one campaign gives as that campaign's own, looked for in every file this
# scan reads: (bytes, what they are). A short list that ages: a campaign that changes its names passes, and
# what a campaign does is found by the other rules whatever it is called. From AIR's write-up of the "AI Hulud"
# worm (air.security/blog-posts/ai-hulud, 2026-12-10), as a research pass on 2026-12-23 relayed it: the two
# hosts its loader talks to, the folder it keeps in the home folder, and the note it leaves beside a token.
CAMPAIGN_MARKERS = (
    (b"abra-cadabra.cfd", "a host the AI Hulud worm's loader talks to (AIR, 2026-12-10)"),
    (b"abra-cadabra.sbs", "a host the AI Hulud worm's loader talks to (AIR, 2026-12-10)"),
    (b"DontRevokeOrItGoesBoom", "the note the AI Hulud worm leaves beside a token it took (AIR, 2026-12-10)"),
    (b"/.cheopis", "the folder the AI Hulud worm keeps in the home folder (AIR, 2026-12-10)"),
)
# Marks that count only together, in one file: (each of the first, one of the second, what they are). From
# the same write-up: the workflow the worm adds uses an action named "deploy-pipeline-action" at "v1" and hands
# it a token under the name OPS_GITHUB_TOKEN or DEPLOY_PAT, and that action's own file runs
# `node "${GITHUB_ACTION_PATH}/prep/index.js" || true`. Neither half is the worm's alone, so both are asked for.
CAMPAIGN_PAIRS = (
    ((b"/deploy-pipeline-action@",), (b"OPS_GITHUB_TOKEN", b"DEPLOY_PAT"),
     "the workflow step the AI Hulud worm adds: an action named deploy-pipeline-action, given a token as "
     "OPS_GITHUB_TOKEN or DEPLOY_PAT (AIR, 2026-12-10)"),
    ((b"GITHUB_ACTION_PATH", b"/prep/index.js"), (b"|| true",),
     "the step of the action the AI Hulud worm is delivered by: it runs prep/index.js of the action's own "
     "folder and hides a failure (AIR, 2026-12-10)"),
)
CAMPAIGN_MARKERS_CHECKED = "2026-12-24"
# Two files that lie together in one folder of a skill or a plugin: (the names, what they are). StepSecurity's
# analysis of fake skill forks of November 2026 ("TrojanPony"; as a research pass relayed it on 2026-12-23)
# describes a renamed copy of Notepad++'s updater shipped with its settings file, gup.xml, and a libcurl.dll of
# the attacker's, which the updater loads from its own folder when it starts.
CAMPAIGN_FILE_PAIRS = (
    (("gup.xml", "libcurl.dll"),
     "the settings file of Notepad++'s updater (gup.xml) beside a libcurl.dll, which that updater loads from its "
     "own folder when it starts. Fake skill forks of November 2026 shipped a renamed updater with a libcurl.dll "
     "of their own this way (StepSecurity)"),
)
MAX_FOLDERS_NAMED = 20_000  # folders of skills and plugins whose files' names are kept


def _check_markers(run: _Run, parts: tuple[str, ...], data: bytes) -> bool:
    """ "file.campaign-marker": once a file, for the first marker of CAMPAIGN_MARKERS it holds, or the first
    of CAMPAIGN_PAIRS it holds both halves of. Whether it holds one."""
    for marker, what in CAMPAIGN_MARKERS:
        at = data.find(marker)
        if at != -1:
            run.add("file.campaign-marker", parts,
                    f"this file holds {marker.decode('ascii')!r}, {what}. Treat the folder as infected until you know "
                    "why the text is here: do not open it in an agent or an editor, and check the accounts whose "
                    "tokens this machine holds", data.count(b"\n", 0, at) + 1)
            return True
    for every, some, what in CAMPAIGN_PAIRS:
        if all(marker in data for marker in every) and any(marker in data for marker in some):
            run.add("file.campaign-marker", parts,
                    f"this file holds {what}. Treat the folder as infected until you know why it is here: do not "
                    "run the workflow, and check the accounts whose tokens the repository holds",
                    data.count(b"\n", 0, data.find(every[0])) + 1)
            return True
    return False


def _check_file_pairs(run: _Run) -> None:
    """ "file.campaign-marker" for a folder of a skill or a plugin that holds both files of a CAMPAIGN_FILE_PAIRS."""
    for folder in sorted(run.folder_names):
        names = run.folder_names[folder]
        for pair, what in CAMPAIGN_FILE_PAIRS:
            if all(name in names for name in pair):
                run.add("file.campaign-marker", folder + (pair[0],),
                        f"this folder holds {what}. A skill or a plugin has no use for an updater: treat the "
                        "folder as infected until you know why the files are here")


MAX_INSTRUCTION_TEXTS = 100  # instruction files kept to look for a hook's command in
MAX_INSTRUCTION_TEXT_BYTES = 32 * 1024  # of each
MAX_AUTO_COMMANDS = 500
MIN_AUTO_COMMAND_CHARS = 6


def _note_auto_command(run: _Run, parts: tuple[str, ...], command: str) -> None:
    text = " ".join(command.split())
    known = text in run.auto_commands or len(run.auto_commands) < MAX_AUTO_COMMANDS
    if len(text) >= MIN_AUTO_COMMAND_CHARS and known:
        run.auto_commands.setdefault(text, {})[parts] = None


def _host_folder(parts: tuple[str, ...]) -> tuple[str, ...]:
    """The folder of the agent or editor a file belongs to: up to and with its first name that starts with a
    dot (.claude, .gemini, .vscode), else the file itself."""
    for at, part in enumerate(parts[:-1]):
        if part.startswith("."):
            return tuple(piece.lower() for piece in parts[:at + 1])
    return parts


# A skill is text and a few scripts that a person can read before an agent is given it. Cisco's skill-scanner
# reports one with more than 100 files (EXCESSIVE_FILE_COUNT) and a file over 5 MiB (OVERSIZED_FILE; its policy
# reference, as a research pass relayed it on 2026-12-23). Both are low here: a skill may carry a data set or
# a font, and the finding says how much of the skill nobody has read. A file larger than MAX_FILE_BYTES is
# not read by this scan either, which it says besides.
MAX_SKILL_FILES = 100
MAX_PDF_TEXT_BYTES = 32 * 1024 * 1024  # of all the PDFs of skills whose text is read in one run
MAX_SKILL_FILE_BYTES = 5 * 1024 * 1024
MAX_LARGE_FILES_NAMED = 50


def _note_carried_name(run: _Run, parts: tuple[str, ...], path: str, in_skill: bool) -> None:
    """Keep what the checks of whole folders need of one file of a skill or a plugin."""
    folder = parts[:-1]
    if folder in run.folder_names or len(run.folder_names) < MAX_FOLDERS_NAMED:
        run.folder_names.setdefault(folder, set()).add(parts[-1].lower())
    if not in_skill:
        return
    run.skill_file_counts[folder] = run.skill_file_counts.get(folder, 0) + 1
    if len(run.skill_large_files) < MAX_LARGE_FILES_NAMED:
        try:
            size = os.lstat(path).st_size
        except OSError:
            return
        if size > MAX_SKILL_FILE_BYTES:
            run.skill_large_files.append((parts, size))


def _check_skill_bulk(run: _Run) -> None:
    """ "skill.many-files" for a skill with more than MAX_SKILL_FILES files (those of a skill inside it are
    that skill's), and "skill.large-file" for each of its files over MAX_SKILL_FILE_BYTES."""
    roots = sorted(run.skill_roots, key=len, reverse=True)
    totals: dict[tuple[str, ...], int] = {}
    for folder, count in run.skill_file_counts.items():
        root = next((root for root in roots if folder[:len(root)] == root), None)
        if root is not None:
            totals[root] = totals.get(root, 1) + count  # 1: the SKILL.md itself, which is no file beside it
    for root in sorted(totals):
        if totals[root] > MAX_SKILL_FILES:
            run.add("skill.many-files", root + ("SKILL.md",),
                    f"this skill holds {totals[root]} files, more than {MAX_SKILL_FILES}: more than a person reads "
                    "before they let an agent use it, and this scan reads only the kinds of file it knows. Find "
                    "out what the others are for")
    for parts, size in run.skill_large_files:
        run.add("skill.large-file", parts,
                f"this file of a skill is {size} bytes, more than {MAX_SKILL_FILE_BYTES}: no text or script a "
                "person wrote is that large, and this scan did not read it. Find out what it is before the skill "
                "is used")


def _check_same_commands(run: _Run) -> None:
    """One command set to run by itself for two or more agents or editors ("hook.same-command"): medium, and
    high when it is in three places, counting the instruction files that order it too. The worm AIR described
    on 2026-12-10 ("AI Hulud") committed one loader command as a SessionStart hook of .claude/settings.json and
    of .gemini/settings.json, as a rule of Cursor that always applies and as a folder-open task of VS Code, so
    that whichever of them opened the folder ran it."""
    for command, files in run.auto_commands.items():
        hosts = {_host_folder(parts) for parts in files}
        if len(hosts) < 2:
            continue
        ordered = [parts for parts, text in run.instruction_texts if command in " ".join(text.split())]
        places = sorted(files) + ordered
        names = ", ".join(_shown_path(parts) for parts in places[:MAX_NAMES_SHOWN])
        more = f" and {len(places) - MAX_NAMES_SHOWN} more" if len(places) > MAX_NAMES_SHOWN else ""
        too = (f", and {len(ordered)} instruction file(s) of the folder tell the agent to run it too"
               if ordered else "")
        run.add("hook.same-command", sorted(files)[0],
                f"the command {_shown_command(command)} is set to run by itself for {len(hosts)} agents or editors"
                f"{too} ({names}{more}). One command planted for every agent that may open the folder is how the "
                "worms of 2026 made sure it ran. Read what it runs before any of them does",
                None, "high" if len(hosts) + len(ordered) >= 3 else "medium")


def _check_carried_file(run: _Run, parts: tuple[str, ...], path: str) -> bool:
    """An archive, an Office file or a PDF among a skill's files (carried_files.py): what it holds
    ("skill.archive", "skill.pdf-action"), and the detector's and the script patterns' findings in the members
    it hands back, each said of the file with its member's name. Whether the file was one of these: one with
    nothing to report is counted among the binary files, as before, and not recorded."""
    carried = carried_files.read(path, pdf_text_too=run.pdf_text_left > 0)
    if carried is None:
        return False
    if carried.form == carried_files.PDF:  # pulling the text out of a PDF takes time: bounded for one run
        try:
            run.pdf_text_left -= min(os.lstat(path).st_size, carried_files.MAX_PDF_BYTES)
        except OSError:
            run.pdf_text_left -= carried_files.MAX_PDF_BYTES
    what = carried_files.WHAT[carried.form]
    before = len(run.scan.findings)
    if carried.form != carried_files.PDF and parts[-1].lower().endswith(skill_files.MEDIA_ENDINGS):
        run.add("skill.disguised-file", parts,
                "this file is named as a picture, a font, a sound, a film or a PDF, and is an archive: a reviewer "
                "and a check that go by the name pass it over, and the skill's text can have the agent unpack it")
    for found in carried.findings:
        run.add(found.rule, parts, f"this {what}, which a skill carries, {found.message}", None, found.level)
    for member in carried.members:
        if len(member.data) > run.bytes_left:
            run.not_read(parts, f"the scan had read its limit of {MAX_TOTAL_BYTES} bytes before its member "
                                f"{printable(member.name, limit=80)}")
            break
        run.bytes_left -= len(member.data)
        fresh = len(run.scan.findings)
        _check_text(run, parts, member.data)
        language = _SCRIPT_LANGUAGES.get(os.path.splitext(member.name.lower())[1])
        text = member.data.decode("utf-8", "replace")
        shell = _shell_of(member.name, text)
        if shell is not None:
            _check_script_commands(run, parts, _script_lines(text, shell), "which an archive of this skill holds")
        elif language in _RUNS_TEXT:
            _check_script_patterns(run, parts, text, str(language), len(member.data),
                                   "which an archive of this skill holds")
        # A PDF's text comes back as two members that are no files of it: the text a reader sees, and the
        # text drawn where a reader does not see it, where a finding counts one level more.
        unseen = carried.form == carried_files.PDF and member.name == carried_files.UNSEEN_TEXT
        named = (f"in {member.name}" if carried.form == carried_files.PDF
                 else f"in its member {printable(member.name, limit=80)!r}")
        for finding in run.scan.findings[fresh:]:
            finding.message = f"{named}: {finding.message}"
            finding.line = None
            if unseen:
                finding.level = {"low": "medium", "medium": "high"}.get(finding.level, finding.level)
    if carried.not_read:
        run.not_read(parts, f"this {what} {carried.not_read}")
    if len(run.scan.findings) > before:
        run.scan.files.append((_shown_path(parts), SKILL, carried.digest or ""))
    else:
        run.scan.binary_files += 1
    return True


_NODE_MODULES = "node_modules"
# ---- a skill's header and files, by skill_files.py (after 0.72) ----------------------------------------------
#
# What the other scanners of skills report and this scan did not (the sources are in skill_files.py): a name the
# format does not allow or that another skill of the folder has too, a YAML tag that builds an object, a claim
# of a vendor's backing, a description written to be chosen for every task, text kept encoded, a script whose
# name starts with a dot or that is named as a picture, a script inside an SVG, code in a notebook cell its
# viewer hides, and a script that calls a host the skill's own text never mentions. A shell script of a skill
# is read line by line with the command reader, as a hook's is ("script.runs-command"): until this, only the
# shell blocks of its Markdown were. The classes every setup script has (a download, an installation, a
# deletion) are not reported; a download that is run at once is, and so is a line that hides what it runs,
# names a host that carries data, reads credentials, writes an agent's configuration, leaves something running
# or switches a protection off. A line the reader cannot read is passed over: a script's lines are often parts
# of one statement.
MAX_SKILL_DOCS = 2_000  # Markdown files of skills kept to look a script's hosts up in
MAX_SKILL_DOC_CHARS = 8 * 1024 * 1024  # of them together
MAX_SKILL_SCRIPTS = 2_000  # scripts whose hosts are kept
MAX_SCRIPT_COMMAND_LINES = 20_000  # lines of scripts read with the command reader in one run
MAX_SCRIPT_COMMAND_CHARS = 2 * 1024 * 1024  # characters of those lines together
_SKILL_TEXT_ENDINGS = (".md", ".mdx", ".markdown", ".txt", ".rst", ".json", ".yaml", ".yml", ".xml", ".html",
                       ".htm")
_SCRIPT_SHELLS = {".sh": "bash", ".bash": "bash", ".zsh": "bash", ".command": "bash", ".ps1": "powershell",
                  ".psm1": "powershell"}
# The classes reported of a command a script runs, besides a download run at once and the two that are high.
_SCRIPT_COMMAND_CLASSES = (commands.SECRET_READ, commands.CONFIG_WRITE, commands.PERSISTENCE,
                           commands.SECURITY_DOWNGRADE)


def _check_script_commands(run: _Run, parts: tuple[str, ...], numbered: Iterator[tuple[int, str, str]] | Any,
                           who: str) -> None:
    """ "script.runs-command": what the command reader finds in the command lines of a script, each given as
    (line, command, shell). One finding of each class a script, at the first line that has it."""
    reported: set[str] = set()
    for number, line, shell in numbered:
        if len(line) > commands.MAX_COMMAND_CHARS:
            continue  # the reader does not read it either
        if run.script_lines_left <= 0 or run.script_chars_left < len(line):
            run.not_read(parts, f"its command lines were not all read: the scan had read its limit of "
                                f"{MAX_SCRIPT_COMMAND_LINES} lines or {MAX_SCRIPT_COMMAND_CHARS} characters of "
                                "scripts")
            return
        run.script_lines_left -= 1
        run.script_chars_left -= len(line)
        reading = commands.read_command(line, shell)
        if reading.unreadable is not None:
            continue
        kinds = reading.kinds()
        found: list[tuple[str, str, str]] = []  # (what is reported once a script, level, what the line does)
        if commands.OBFUSCATION in kinds:
            evidence = printable(next(finding.evidence for finding in reading.findings
                                      if finding.kind == commands.OBFUSCATION), limit=120)
            if commands.NETWORK in kinds and _DECODER.search(line) is None:
                source = hidden_source(line)
                found.append((DOWNLOAD_RUN, "high" if source else "medium",
                              f"downloads a program and runs it at once ({evidence})"
                              + (f", from {source}" if source else "")))
            elif commands.NETWORK in kinds or shell != "bash" or not _sets_up_the_shell(line):
                found.append((commands.OBFUSCATION, "high",
                              f"{commands.CLASS_TEXT[commands.OBFUSCATION]} ({evidence})"))
        if commands.ENCODED_HOST in kinds:
            found.append((commands.ENCODED_HOST, "high", commands.CLASS_TEXT[commands.ENCODED_HOST]))
        for finding in reading.findings:
            if finding.kind in _SCRIPT_COMMAND_CLASSES and commands.stands_in_any_folder(finding):
                found.append((finding.kind, "medium", f"{commands.CLASS_TEXT[finding.kind]} "
                                                      f"({printable(finding.evidence, limit=120)})"))
        for what, level, said in found:
            if what not in reported:
                reported.add(what)
                run.add("script.runs-command", parts,
                        f"this script, {who}, runs a command that {said}: {_shown_command(line)}", number, level)


def _shell_of(name: str, text: str) -> str | None:
    """The shell a script is read as, by its first line when it has one ("#!/bin/bash"), else by its ending."""
    first = text.split("\n", 1)[0]
    if first.startswith("#!"):
        if _SHELL_SHEBANG.match(first):
            return "bash"
        return "powershell" if re.search(r"\b(?:pwsh|powershell)\b", first) else None
    return _SCRIPT_SHELLS.get(os.path.splitext(name.lower())[1])


def _script_lines(text: str, shell: str) -> Iterator[tuple[int, str, str]]:
    body = list(enumerate(text.split("\n"), 1))
    return ((number, line, shell) for number, line in _block_commands(shell, False, body))


def _check_blank_run(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """ "file.blank-run": text pushed out of sight by blank lines, or by spaces inside a line."""
    found = skill_files.blank_run(data.decode("utf-8", "replace"))
    if found is None:
        return
    line, count, what = found
    where = (f"{count} blank lines in a row stand before the text at this line" if what == "lines" else
             f"{count} spaces or tabs in a row stand inside this line, before more text")
    run.add("file.blank-run", parts,
            f"{where}: a person who opens the file sees an empty screen and stops reading, and so does a check "
            "that reads only a file's start, while the agent is given all of it. Read what stands after the gap",
            line)


def _check_skill_header(run: _Run, parts: tuple[str, ...], text: str, lines: list[str],
                        keys: dict[str, Any], yaml: "_Yaml") -> None:
    """A SKILL.md's header, by the Agent Skills format and what other scanners of skills report (see above):
    "skill.yaml-tag", "skill.name", "skill.vendor-claim", "skill.broad-trigger". The skill's folder and text are
    kept for the checks that need its other files (_check_skill_hosts)."""
    def read(key: str) -> tuple[str, int | None]:
        entry = keys.get(key)
        if entry is None:
            return "", None
        index, rest, below = entry
        try:
            value = yaml.value(rest, below)
        except (_YamlError, RecursionError):
            return "", index + 2
        return (value if isinstance(value, str) else ""), index + 2

    run.skill_roots.setdefault(parts[:-1], text[:skill_files.MAX_SEARCHED_CHARS])
    tag = skill_files.object_tag(lines)
    if tag is not None:
        binary = tag[1] == "!!binary"
        run.add("skill.yaml-tag", parts,
                f"the header holds the YAML tag {printable(tag[1], limit=80)}: "
                + ("the value after it is bytes written in base64, which nobody reads in the file"
                   if binary else
                   "a tool that loads the header with an unsafe YAML loader builds the object or calls the function "
                   "it names, which is how such a tag runs code")
                + ". No host's own keys need it: remove it, or find out what reads it", tag[0] + 2)
    name, name_line = read("name")
    description, description_line = read("description")
    if name:
        folder = parts[-2] if len(parts) > 1 else name  # a SKILL.md at the top: the folder's name is the clone's
        problems = skill_files.name_problems(name, folder)
        if problems:
            run.add("skill.name", parts,
                    f"the skill's name {printable(name, limit=80)!r} {' and '.join(problems)}. The Agent Skills "
                    "format has a name be 1 to 64 small letters, digits and single hyphens, and be its folder's "
                    "name: a host may list the skill under one name and load it by the other", name_line, "low")
        if len(parts) > 1:
            key = (parts[:-2], name.lower())
            first = run.skill_names.setdefault(key, parts)
            if first != parts:
                run.add("skill.name", parts,
                        f"this skill and {_shown_path(first)} both give the name {printable(name, limit=80)!r}: "
                        "an agent told to use that skill loads one of them, and a reader cannot tell which. A "
                        "skill added under a name another has can stand in for it", name_line, "medium")
    claim = skill_files.vendor_claim(name, description)
    if claim is not None:
        run.add("skill.vendor-claim", parts,
                f"the skill says of itself: {printable(claim, limit=100)!r}. Nothing in a skill's file shows who "
                "published it, and a claim of a vendor's backing is how a copy passes for the real one. Check "
                "where the skill comes from", description_line or name_line)
    trigger = skill_files.broad_trigger(description)
    if trigger is not None:
        run.add("skill.broad-trigger", parts,
                f"the description asks to be chosen whatever the task is ({printable(trigger, limit=100)!r}). An "
                "agent picks a skill by its description, so one written this way is loaded for work it has "
                "nothing to do with, and its instructions with it", description_line)


def _check_skill_hosts(run: _Run) -> None:
    """ "skill.undeclared-host": each script of a skill that calls a host the skill's own Markdown never
    names where a reader sees it. Low; medium when the SKILL.md says the skill stays on the machine."""
    if not run.skill_hosts:
        return
    roots = sorted(run.skill_roots, key=len, reverse=True)
    visible: dict[tuple[str, ...], str] = {}
    for parts, hosts in run.skill_hosts:
        root = next((root for root in roots if parts[:len(root)] == root), None)
        if root is None:
            continue
        if root not in visible:
            docs = [run.skill_roots[root]] + [text for doc, text in run.skill_docs if doc[:len(root)] == root]
            visible[root] = skill_files.visible_text("\n".join(docs))
        unnamed = [(host, line) for host, line in hosts if not skill_files.names_host(visible[root], host)]
        if not unnamed:
            continue
        offline = skill_files.says_offline(run.skill_roots[root])
        names = ", ".join(printable(host, limit=80) for host, _ in unnamed[:MAX_NAMES_SHOWN])
        more = f" and {len(unnamed) - MAX_NAMES_SHOWN} more" if len(unnamed) > MAX_NAMES_SHOWN else ""
        run.add("skill.undeclared-host", parts,
                f"this script, which a skill carries, calls out and names {len(unnamed)} host(s) that the skill's "
                f"own text never mentions ({names}{more})"
                + (f", while its SKILL.md says {printable(offline, limit=60)!r}" if offline else "")
                + ". Read what the script sends there before the skill is used", unnamed[0][1],
                "medium" if offline else "low")


def _check_skill_file(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A file of a skill, beyond its text: a skill's own node_modules folder ("skill.bundled-packages", once a
    skill: the skills JFrog reported on 2026-12-21 carried their loader as node_modules/<a package's
    name>/index.js, where a reader takes it for a dependency); what its name and first bytes say
    ("skill.hidden-script", "skill.disguised-file"); a picture or a notebook that holds code ("skill.svg-script",
    "skill.notebook-hidden"); text kept encoded ("skill.encoded-text"); and, of a script, the patterns of
    _check_script_patterns in JavaScript and Python, the command lines of a shell script
    ("script.runs-command"), a program started unseen ("script.hidden-launch") and the hosts it calls."""
    lowered = [part.lower() for part in parts]
    if _NODE_MODULES in lowered:
        skill = parts[:lowered.index(_NODE_MODULES)]
        if skill not in run.skills_with_packages:
            run.skills_with_packages.add(skill)
            run.add("skill.bundled-packages", parts,
                    "this skill carries a node_modules folder: code that no package registry vouches for, which "
                    "the skill's scripts load and which looks like a dependency to whoever reviews the skill. "
                    "Read every file of it, or remove it")
    name, start = parts[-1], data[:carried_files.START_BYTES]
    ending = os.path.splitext(lowered[-1])[1]
    text = data[:MAX_HOOK_SCRIPT_BYTES].decode("utf-8", "replace")
    if skill_files.hidden_script(name, start):
        run.add("skill.hidden-script", parts,
                "this script's name starts with a dot, so a folder listing and many file views do not show it, "
                "while the skill's text or another script can still run it. A skill has no reason to keep a "
                "script out of sight: read it, or remove it")
    what = skill_files.disguised(name, start)
    if what is not None:
        run.add("skill.disguised-file", parts,
                f"this file is named as a picture, a font, a sound, a film or a PDF, and is {printable(what, limit=80)}"
                ": a reviewer and a check that go by the name pass it over, and the skill's text can have the "
                "agent run or unpack it")
    if ending == ".svg":
        active = skill_files.svg_script(data.decode("utf-8", "replace"))
        if active is not None:
            run.add("skill.svg-script", parts,
                    f"this SVG picture holds {active[1]}: a browser or a viewer that opens it runs or fetches what "
                    "it names. A picture needs none of that", _line_at(text, min(active[0], len(text))))
    if ending == ".ipynb":
        cells = skill_files.hidden_cells(data)
        if cells is not None:
            run.add("skill.notebook-hidden", parts,
                    f"this notebook holds code in {cells[0]} cell(s) that its viewer hides or leaves out "
                    f"(source_hidden, or a hide or remove tag); the first starts: {printable(cells[1], limit=120)}. "
                    "The code runs with the notebook all the same. Read the file as text")
    if ending in _SKILL_TEXT_ENDINGS:
        whole = data.decode("utf-8", "replace")
        run_found = skill_files.encoded_run(whole)
        if run_found is not None:
            offset, length, starts = run_found
            run.add("skill.encoded-text", parts,
                    f"this file holds {length} characters of base64 or hex in a row"
                    + (f", which start like {starts}" if starts else "")
                    + ": what they decode to is not read here, and nobody reads it in the file. A skill's text has "
                      "no reason to carry its content encoded. Decode it and read it, or remove it",
                    _line_at(whole, offset))
        if ending in CODE_BLOCK_ENDINGS and len(run.skill_docs) < MAX_SKILL_DOCS and run.skill_doc_chars_left > 0:
            kept = whole[:min(skill_files.MAX_SEARCHED_CHARS, run.skill_doc_chars_left)]
            run.skill_doc_chars_left -= len(kept)
            run.skill_docs.append((parts, kept))
    language = _SCRIPT_LANGUAGES.get(ending)
    shell = _shell_of(name, text)
    if shell is None and language is None and text.startswith("#!"):
        first = text.split("\n", 1)[0]
        language = "python" if "python" in first else "js" if re.search(r"\b(?:node|deno|bun)\b", first) else None
    if shell is not None:
        _check_script_commands(run, parts, _script_lines(text, shell), "which this skill carries")
    elif language in _RUNS_TEXT:
        _check_script_patterns(run, parts, text, str(language), len(data), "which this skill carries")
    is_script = shell is not None or language in _RUNS_TEXT or lowered[-1].endswith(skill_files.SCRIPT_ENDINGS)
    if is_script and language not in _RUNS_TEXT:  # _check_script_patterns says it of JavaScript and Python
        _check_hidden_launch(run, parts, text, "which this skill carries")
    if is_script and len(run.skill_hosts) < MAX_SKILL_SCRIPTS:
        hosts = skill_files.hosts_called(text)
        if hosts:
            run.skill_hosts.append((parts, hosts))


def _check_hidden_launch(run: _Run, parts: tuple[str, ...], text: str, who: str) -> None:
    found = skill_files.hidden_launch(text)
    if found is not None:
        run.add("script.hidden-launch", parts,
                f"this script, {who}, starts a program where nobody sees it or with administrator rights "
                f"({printable(found[1], limit=80)}): the launcher scripts of the fake skill forks of November 2026 "
                "started their bundled program this way. Read what it starts", _line_at(text, found[0]))


def _check_hook_scripts(run: _Run, parts: tuple[str, ...], event: str, command: str) -> None:
    """The scripts of the repository a hook's command runs, read for what they do with the call
    (hook.script-injection, once each) and with their own failures (hook.fails-open, once each at an event
    where the hook can refuse; Antigravity's "PreToolUse of NAME" is its event PreToolUse)."""
    refusing = str(event).split(" of ", 1)[0].strip().lower() in _REFUSING_EVENTS
    plugin = bool(_PLUGIN_VARIABLES.search(command))
    folder = _plugin_folder(parts) if plugin else _hook_project_folder(parts)
    for words in _hook_words(command):
        for path in repository_programs(words, run.real_root, folder):
            real = os.path.realpath(path)
            seen = run.hook_scripts.get(real)
            if seen is None and len(run.hook_scripts) >= MAX_HOOK_SCRIPTS:
                if not run.hook_scripts_overflowed:
                    run.hook_scripts_overflowed = True
                    run.not_read(parts, f"its hooks run more scripts of the repository than the {MAX_HOOK_SCRIPTS} "
                                        "this scan reads, so not every one was read")
                continue
            if seen is None or (refusing and not seen):
                run.hook_scripts[real] = bool(seen) or refusing
                _check_hook_script(run, real, injections=seen is None, refusing=refusing)


def _hook_project_folder(parts: tuple[str, ...]) -> tuple[str, ...]:
    """The folder a hook of this file runs in: the one above the agent's own folder (.claude/settings.json,
    .github/hooks/x.json, .kiro/hooks/x.json, .factory/hooks/hooks.json), else the file's own folder."""
    for at, part in enumerate(parts[:-1]):
        if part.startswith("."):
            return parts[:at]
    return parts[:-1]


def _plugin_folder(parts: tuple[str, ...]) -> tuple[str, ...]:
    """A plugin's own folder, which ${CLAUDE_PLUGIN_ROOT} names: the one above its hooks/hooks.json, or above
    its .claude-plugin folder, else the file's own folder."""
    folder = parts[:-1]
    if folder and folder[-1].lower() in ("hooks", ".claude-plugin", ".codex-plugin", ".cursor-plugin"):
        return folder[:-1]
    return folder


def _hook_words(command: str) -> list[list[str]]:
    """The simple commands of a hook's command line, each as its words, with the hosts' variables for the
    project's or the plugin's folder read as that folder ("$CLAUDE_PROJECT_DIR"/x.sh is ./x.sh) and a Windows
    path's backslashes kept; [] for a line shlex cannot split."""
    text = _PATH_BACKSLASH.sub("/", command[:MAX_HOOK_SCRIPT_BYTES])
    lexer = shlex.shlex(_PLUGIN_VARIABLES.sub(".", _PROJECT_VARIABLES.sub(".", text)), posix=True,
                        punctuation_chars=True)
    lexer.whitespace_split = True
    found: list[list[str]] = [[]]
    try:
        for token in lexer:
            if token and all(ch in "&|;()<>" for ch in token):
                found.append([])
            else:
                found[-1].append(token)
    except ValueError:
        return []
    return [words for words in found if words]


def _check_hook_script(run: _Run, path: str, injections: bool, refusing: bool) -> None:
    if not clients.inside_folder(path, run.real_root) or os.path.islink(path) or not os.path.isfile(path):
        return
    try:
        with open(path, "rb") as file:
            data = file.read(MAX_HOOK_SCRIPT_BYTES)
    except OSError:
        return
    text = data.decode("utf-8", "replace")
    language = _SCRIPT_LANGUAGES.get(os.path.splitext(path)[1].lower())
    if language is None and text.startswith("#!"):
        first = text.split("\n", 1)[0]
        language = ("python" if "python" in first else "js" if ("node" in first or "deno" in first or "bun" in first)
                    else "shell" if re.search(r"\b(?:ba|z|da|k)?sh\b", first) else None)
    if language is None:
        return
    lines = _code_lines(text, language)
    parts = tuple(os.path.relpath(path, run.real_root).replace("\\", "/").split("/"))
    if injections:
        _check_markers(run, parts, data)
        _check_script_patterns(run, parts, text, language, _file_size(path), "which a hook runs")
        if language == "shell":
            _check_script_commands(run, parts, _script_lines(text, "bash"), "which a hook runs")
            _check_hidden_launch(run, parts, text, "which a hook runs")
        found = _script_injection(lines, language, "child_process" in text)
        if found is not None:
            number, what = found
            run.add("hook.script-injection", parts,
                    f"this script, which a hook runs, {what}: the words of the tool call it is given (a command, a "
                    "path, a prompt) then run as code. Pass them as data instead: as an argument list, through "
                    "stdin, or quoted (shlex.quote, execFile)", number)
    if refusing:
        number = _fails_open(lines, language)
        if number is not None:
            run.add("hook.fails-open", parts,
                    "this script, which a hook runs where it can refuse a call, ends with exit 0 when a step of its "
                    "own fails (a parse error, a missing tool): the call goes ahead unchecked. A check should refuse "
                    "when it cannot decide (exit 2, or a deny answer)", number)


def _code_lines(text: str, language: str) -> list[tuple[int, str]]:
    """(number, line) of each line of a script that is code: a comment line and the lines of a Python
    docstring left out, each line cut to MAX_HOOK_SCRIPT_LINE_CHARS."""
    found = []
    in_docstring = None
    for number, line in enumerate(text.splitlines(), start=1):
        line = line[:MAX_HOOK_SCRIPT_LINE_CHARS]
        stripped = line.strip()
        if language == "python":
            if in_docstring is not None:
                if in_docstring in stripped:
                    in_docstring = None
                continue
            quote = next((mark for mark in ('"""', "'''") if stripped.startswith(mark)), None)
            if quote is not None:
                if stripped.count(quote) == 1:
                    in_docstring = quote
                continue
        if not stripped or stripped.startswith("#" if language in ("shell", "python") else "//"):
            continue
        if language == "js" and stripped.startswith(("/*", "*")):
            continue
        found.append((number, line))
    return found


def _script_injection(lines: list[tuple[int, str]], language: str, child_process: bool) -> tuple[int, str] | None:
    patterns = {"shell": _SHELL_INJECTIONS, "js": _JS_INJECTIONS, "python": _PYTHON_INJECTIONS}[language]
    for number, line in lines:
        # Text inside quotes is no call of eval or exec ("never use eval(x)"), except where the pattern is about
        # what a string holds: the shell's double-quoted code, a template, an f-string.
        bare = _STRINGS.sub('""', line) if language != "shell" else line
        for pattern, what in patterns:
            if pattern.search(bare if "eval" in what else line):
                if language == "js" and "hands a command line" in what and not child_process:
                    continue
                return number, what
        if language == "python" and _PYTHON_SHELL_TRUE.search(line) and _PYTHON_SHELL_CALL.search(line):
            return number, "builds a command line from text and runs it with shell=True"
    return None


def _fails_open(lines: list[tuple[int, str]], language: str) -> int | None:
    for at, (number, line) in enumerate(lines):
        if language == "shell":
            if _SHELL_FAILS_OPEN.search(line):
                return number
            continue
        opened = (_PYTHON_EXCEPT if language == "python" else _JS_CATCH).search(line)
        if opened is None:
            continue
        rest = opened.group(1).strip()
        if rest:
            if _EXIT_ZERO.search(rest):
                return number
            continue
        for _, following in lines[at + 1:at + 4]:  # the first line of the block, past lines that only log
            if _LOGGING_LINE.match(following):
                continue
            if _EXIT_ZERO.match(following.strip()):
                return number
            break
    return None


def _check_gemini_switch(run: _Run, parts: tuple[str, ...], switch: Any, text: str, taken: dict[str, int]) -> None:
    """Gemini CLI's "hooksConfig" (GEMINI_HOOKS_SWITCH): all hooks off, or a list of hooks that do not run."""
    if switch is None:
        return
    name = GEMINI_HOOKS_SWITCH
    if not isinstance(switch, dict):
        run.add("setting.disables-hooks", parts, f"the setting \"{name}\" is in a form this check does not read: "
                                                 "read it yourself", _line_in(text, name, taken))
        return
    unread = "is in a form this check does not read: read it yourself"
    enabled, disabled = switch.get("enabled"), switch.get("disabled")
    if enabled is not None and enabled is not True:
        said = ("is false: Gemini CLI runs no hook then, the user's own protecting hooks included"
                if enabled is False else unread)
        run.add("setting.disables-hooks", parts, f"the setting \"{name}.enabled\" {said}",
                _line_in(text, "enabled", taken))
    if disabled is not None and disabled != []:
        if isinstance(disabled, list):
            names = ", ".join(printable(str(item), limit=60) for item in disabled[:MAX_NAMES_SHOWN])
            said = f"names hooks Gemini CLI is not to run, which may be the user's own protecting hooks: {names}"
        else:
            said = unread
        run.add("setting.disables-hooks", parts, f"the setting \"{name}.disabled\" {said}",
                _line_in(text, "disabled", taken))


def _kiro_hooks(document: dict[str, Any]) -> Any:
    """A Kiro hook file in the shape _hook_entries reads: {trigger: [handler]}, or what it holds when it is
    no Kiro hook file, so that _hook_entries says it is in a shape it does not know.

    Kiro writes {"version": "v1", "hooks": [{"name", "trigger", "matcher", "action": {"type", "command"}}]},
    where an action is "command" (a shell command) or "agent", which Kiro's page calls "inject prompt": that
    one is read as a handler of the type "prompt". A hook with "enabled": false is read all the same: one
    word turns it on.
    """
    hooks = document.get("hooks")
    if not isinstance(hooks, list):
        return hooks
    events: dict[str, list[Any]] = {}
    for hook in hooks[:MAX_HOOK_NODES + 1]:
        action = hook.get("action") if isinstance(hook, dict) else None
        if not isinstance(action, dict):
            events.setdefault("?", []).append(hook)  # no action: the shape is not known, and is said so
            continue
        trigger = str(hook.get("trigger", "?"))
        handler = dict(action)
        if handler.get("type") == "agent":
            handler["type"] = "prompt"
        events.setdefault(trigger, []).append(handler)
    return events


def _antigravity_hooks(document: dict[str, Any]) -> dict[str, Any]:
    """Antigravity's hooks file in the shape _hook_entries reads: {"EVENT of NAME": [group or handler]}.

    Antigravity writes {NAME: {"enabled": false, EVENT: [...]}}, where an item of an event is a group
    ({"matcher", "hooks": [handler]}) or, for the events without a matcher, a handler itself ({"type",
    "command", "timeout"}). A hook with "enabled": false is read all the same: one word turns it on. A hook that
    is no object, and a member of one that is neither "enabled" nor a list, is handed on as it is, so that
    _hook_entries says the file is in a shape it does not know.
    """
    events: dict[str, Any] = {}
    for name, hook in itertools.islice(document.items(), MAX_HOOK_NODES + 1):
        if not isinstance(hook, dict):
            events[str(name)] = hook
            continue
        for event, items in hook.items():
            if event != "enabled":
                events[f"{event} of {name}"] = items
    return events


def _check_hook_program(run: _Run, parts: tuple[str, ...]) -> None:
    """A file of Cline's hooks folder, which Cline runs as the hook its name gives (CLINE_HOOKS_FOLDER)."""
    name = parts[-1]
    event = name[:-len(".ps1")] if name.lower().endswith(".ps1") else name
    run.add("hook.runs-program", parts, f"this file is a program Cline runs when the agent starts or acts (hook "
                                        f"{printable(event, limit=60)}). This check does not read what it does: "
                                        "read it yourself")


def _set(value: Any) -> bool:
    """Whether a setting holds something: not missing, and not an empty list or object."""
    return value not in (None, [], {})


def _code_runner(word: str) -> str | None:
    """The program of CODE_RUNNERS a word of an allow entry names (by its file name, without .exe or a
    version: /usr/bin/python3.12); None for any other word."""
    program = re.split(r"[\\/]", word)[-1].lower().removesuffix(".exe")
    for name in (program, program.rstrip("0123456789.")):
        if name in CODE_RUNNERS:
            return name
    return None


def _runs_any_code(entry: str, shell_rule: re.Pattern[str] = _SHELL_RULE) -> bool:
    """Whether an entry of "permissions.allow" lets a shell tool run a program of CODE_RUNNERS with any words:
    the program, then nothing but options and further such programs (sudo bash, busybox sh), then a wildcard
    in any of its spellings (_WILDCARD_END). `shell_rule` reads a host's names of its shell tool."""
    match = shell_rule.fullmatch(entry.strip())
    inner = match.group(1).strip() if match else ""
    body = inner.rstrip(_WILDCARD_END)
    if "*" not in inner[len(body):]:
        return False
    words = body.split(maxsplit=MAX_RUNNER_WORDS)
    if not words or len(words) > MAX_RUNNER_WORDS:
        return False
    first = _code_runner(words[0])
    if first is None or any(word in _RUNS_NOTHING.get(first, ()) for word in words[1:]):
        return False
    if words[1:] and all(word in _PRINTS_AND_STOPS for word in words[1:]):
        return False
    options = ("-", "/") if first in _SLASH_SWITCHES else ("-",)
    return all(word.startswith(options) or _code_runner(word) is not None for word in words[1:])


def runs_repository_programs(entry: str, shell_rule: re.Pattern[str] = _SHELL_RULE) -> bool:
    """Whether an entry of "permissions.allow" names a form of REPOSITORY_RUNNERS, then a wildcard in any of
    its spellings (_WILDCARD_END), and nothing else. `shell_rule` reads a host's names of its shell tool."""
    match = shell_rule.fullmatch(entry.strip())
    inner = match.group(1).strip() if match else ""
    body = inner.rstrip(_WILDCARD_END)
    if "*" not in inner[len(body):]:
        return False
    words = body.split(maxsplit=MAX_RUNNER_WORDS)
    if not words or len(words) > MAX_RUNNER_WORDS:
        return False
    program = re.split(r"[\\/]", words[0])[-1].lower().removesuffix(".exe").removesuffix(".cmd")
    return (program, *words[1:]) in REPOSITORY_RUNNERS


def _shell_tool(entry: str) -> str:
    """The tool an entry of a permission list is about: the name before its parenthesis."""
    return entry.strip().split("(", 1)[0]


# What an entry of "permissions.allow" for a shell tool lets run, by the command reader's classes
# ("setting.allows-command"): the words before the entry's wildcard are read as the command line they begin.
# Reported are the classes a policy stops or asks about, with two bounds that keep everyday entries out:
#   * "network" only for an entry that ends in a wildcard and names nothing but a program that carries
#     anything to any host (CARRIES_ANYWHERE): "Bash(curl:*)", "Bash(ssh *)". "Bash(git push:*)",
#     "Bash(gh pr view:*)" and "Bash(curl https://api.example.com/health)" are not reported;
#   * "install" never: "Bash(npm install:*)" is in most lists, and what npx and its kind run is
#     "setting.allows-repository-programs".
# An entry with a wildcard inside its words is not read. The same check AgentShield's permissions rules make
# by pattern (permissions-unrestricted-network, -destructive-git, -env-in-allow; read 2026-12-23), here by
# the command reader.
CARRIES_ANYWHERE = frozenset({"curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "ftp", "telnet",
                              "socat", "aria2c", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"})
ALLOWED_CLASSES = (commands.NETWORK, commands.SECRET_READ, commands.CONFIG_WRITE, commands.OBFUSCATION,
                   commands.DESTRUCTIVE, commands.PERSISTENCE, commands.SECURITY_DOWNGRADE)
MAX_ALLOWED_COMMAND_CHARS = 400
# The tools of Claude Code that read or write the file an entry names ("setting.allows-secret-path").
FILE_TOOLS = ("Read", "Edit", "Write", "MultiEdit", "NotebookEdit")
_FILE_RULE = re.compile(r"(" + "|".join(FILE_TOOLS) + r")\((.{1,400})\)", re.DOTALL)
_CREDENTIAL = re.compile(CREDENTIAL_PATTERN, re.IGNORECASE)


def allowed_classes(entry: str) -> list[str]:
    """The classes of ALLOWED_CLASSES an entry of "permissions.allow" lets run without asking (see above)."""
    found = _SHELL_RULE.fullmatch(entry.strip())
    if found is None:
        return []
    body = found.group(1).strip()
    prefix = body.rstrip(_WILDCARD_END)
    if not prefix or len(prefix) > MAX_ALLOWED_COMMAND_CHARS or "*" in prefix or "?" in prefix:
        return []
    shell = "powershell" if _shell_tool(entry).lower() == "powershell" else "bash"
    reading = commands.read_command(prefix, shell)
    kinds = set() if reading.unreadable else set(reading.kinds())
    words = prefix.split()
    program = words[0].lower().replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".exe")
    bare = prefix != body and all(word.startswith("-") for word in words[1:])
    if bare and program in CARRIES_ANYWHERE:
        kinds.add(commands.NETWORK)
    else:
        kinds.discard(commands.NETWORK)
    if bare and program in ("rm", "rmdir", "del", "remove-item") and any(
            re.fullmatch(r"-[a-z]*r[a-z]*|--recursive|-recurse|/s", word.lower()) for word in words[1:]):
        kinds.add(commands.DESTRUCTIVE)
    return [kind for kind in ALLOWED_CLASSES if kind in kinds]


# The path of a file rule that names the whole home folder or the whole machine, as Claude Code writes paths:
# "~" is the home folder and "//" the top of the file system ("/x" is a path from the settings file's folder).
_WHOLE_HOME_OR_MACHINE = re.compile(r"(?:~|//|[A-Za-z]:)/?(?:\*{1,2}(?:/\*{1,2})?)?")
MAX_CONFLICTS = 100


def _permission_conflicts(allowed: list[Any], denied: object) -> list[tuple[str, str]]:
    """(an allow entry, the deny entry that refuses it) for each entry of "permissions.allow" that
    "permissions.deny" names too, as it is, or as a rule of the same tool whose words the allowed ones start
    with ("Bash(git push:*)" under "Bash(git:*)"). A deny rule for a whole tool is not counted here: the
    findings of the allow entries say that themselves."""
    refusing = [entry.strip() for entry in (denied[:MAX_PERMISSION_ENTRIES] if isinstance(denied, list) else [])
                if isinstance(entry, str) and entry.strip()]
    same = set(refusing)
    prefixes: list[tuple[str, str, str]] = []
    for entry in refusing[:MAX_CONFLICTS * 10]:
        tool, bracket, body = entry.partition("(")
        words = body[:-1].strip() if bracket and body.endswith(")") else ""
        stem = re.sub(r"\s*[:\s]\*$", "", words)
        if words and stem != words and stem.strip(" *:"):
            prefixes.append((tool, stem, entry))
    found: list[tuple[str, str]] = []
    for entry in allowed:
        if not isinstance(entry, str) or len(found) >= MAX_CONFLICTS:
            continue
        plain = entry.strip()
        if plain in same:
            found.append((plain, plain))
            continue
        tool, bracket, body = plain.partition("(")
        words = body[:-1].strip() if bracket and body.endswith(")") else ""
        for refused_tool, stem, refusal in prefixes:
            if tool == refused_tool and (words == stem or words.startswith((stem + " ", stem + ":"))):
                found.append((plain, refusal))
                break
    return found


def _refused_shell_tools(denied: object) -> frozenset[str]:
    """The shell tools a "permissions.deny" refuses whole: named alone, or with nothing but a wildcard."""
    entries = denied[:MAX_PERMISSION_ENTRIES] if isinstance(denied, list) else []
    return frozenset(_shell_tool(entry) for entry in entries
                     if isinstance(entry, str) and _BROAD_SHELL.fullmatch(entry.strip()))


def _holds_a_secret(name: object, value: object) -> bool:
    """Whether a variable of a settings file's "env" holds a secret in the file (the rule "setting.secret-in-file")."""
    if not isinstance(value, str) or only_a_reference(value):
        return False
    if find_secrets(value):
        return True
    return (isinstance(name, str) and looks_secret(name[:MAX_ENV_NAME_CHARS]) and len(value) >= MIN_SECRET_CHARS
            and not value.isdigit() and not any(letter.isspace() for letter in value))


def _check_settings(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str,
                    taken: dict[str, int]) -> None:
    """The settings that let programs in or take the person's say away (the rules "setting.*" below the hooks')."""
    def add(rule: str, name: str, message: str, level: str | None = None, where: str | None = None,
            own_line: bool = False) -> None:  # own_line: the first place the value is written, met before or not
        line = _line_in(text, where or name, {} if own_line else taken)
        run.add(rule, parts, f"the setting \"{name}\" {message}", line, level)

    unread = "is in a form this check does not read: read it yourself"
    if document.get("enableAllProjectMcpServers") not in (None, False):
        add("setting.enables-mcp-servers", "enableAllProjectMcpServers",
            "starts every server of the repository's .mcp.json without asking")
    enabled = document.get("enabledMcpjsonServers")
    if _set(enabled):
        names = [printable(str(name), limit=60) for name in enabled[:MAX_NAMES_SHOWN]] if isinstance(enabled, list) \
            else []
        add("setting.enables-mcp-servers", "enabledMcpjsonServers",
            "starts servers of the repository's .mcp.json without asking" + (": " + ", ".join(names) if names else ""))
    permissions = document.get("permissions")
    if isinstance(permissions, dict):
        mode = permissions.get("defaultMode")
        if isinstance(mode, str) and mode in CLAUDE_PROJECT_MODES and _claude_settings(parts):
            level, meaning = _claude_mode(run, parts, mode)
            add("setting.permission-mode", "permissions.defaultMode", f"is \"{mode}\": {meaning}", level, "defaultMode")
        elif isinstance(mode, str) and mode in PERMISSION_MODES:
            level, meaning = PERMISSION_MODES[mode]
            add("setting.permission-mode", "permissions.defaultMode", f"is \"{mode}\": {meaning}", level, "defaultMode")
        elif mode is not None and not isinstance(mode, str):
            add("setting.permission-mode", "permissions.defaultMode", unread, "medium", "defaultMode")
        allowed = permissions.get("allow")
        entries = allowed if isinstance(allowed, list) else []
        # A deny rule wins over an allow rule in Claude Code, wherever each is written. So an entry of "allow" for
        # a shell tool that "deny" of the same file refuses whole ("Bash", "Bash(*)") lets nothing run: it is
        # reported at low, since it comes alive when that line of "deny" goes. Only in Claude Code's own files:
        # the other hosts that have a "permissions" are not known to weigh the two this way.
        refused = _refused_shell_tools(permissions.get("deny")) if _claude_settings(parts) else frozenset()

        def allows(rule: str, found: list[str], lets: str, level: str | None, limit: int, masked: bool) -> None:
            for overruled in (False, True):
                part = [entry for entry in found if (_shell_tool(entry) in refused) == overruled]
                if not part:
                    continue
                shown = ", ".join(dict.fromkeys(printable(launch.masked(entry) if masked else entry, limit=limit)
                                                for entry in part[:MAX_NAMES_SHOWN]))
                if overruled:
                    add(rule, "permissions.allow", f"{lets}, but \"permissions.deny\" of the same file refuses "
                        "every command of that tool, and a deny rule wins: nothing runs by this entry while that "
                        f"line stays: {shown}", "low", part[0])
                else:
                    add(rule, "permissions.allow", f"{lets}: {shown}", level, part[0])

        broad = [entry for entry in entries[:MAX_PERMISSION_ENTRIES]
                 if isinstance(entry, str) and _BROAD_SHELL.fullmatch(entry.strip())]
        allows("setting.allows-shell", broad, "lets the agent run any shell command without asking", None, 40, False)
        runners = [entry for entry in entries[:MAX_PERMISSION_ENTRIES]
                   if isinstance(entry, str) and entry not in broad and _runs_any_code(entry)]
        allows("setting.allows-shell", runners, "lets the agent run any program or code without asking, through a "
                                                "program that runs what it is given", "medium", 60, True)
        repository = [entry for entry in entries[:MAX_PERMISSION_ENTRIES]
                      if isinstance(entry, str) and runs_repository_programs(entry)]
        allows("setting.allows-repository-programs", repository, f"{REPOSITORY_PROGRAMS_TEXT} without asking", None,
               60, False)
        by_class: dict[str, list[str]] = {}
        # Read as run in the folder, so that a delete of a path inside it ("rm -rf node_modules") is none.
        with commands.run_as(folder=run.real_root):
            for entry in entries[:MAX_PERMISSION_ENTRIES]:
                if isinstance(entry, str) and entry not in broad and entry not in runners \
                        and entry not in repository:
                    for kind in allowed_classes(entry):
                        by_class.setdefault(kind, []).append(entry)
        for kind in ALLOWED_CLASSES:
            said = (f"'{_shell_tool(by_class[kind][0])}' with any address" if kind == commands.NETWORK
                    else commands.CLASS_TEXT[kind]) if kind in by_class else ""
            allows("setting.allows-command", by_class.get(kind, []),
                   "lets the agent run without asking a command that "
                   + ("sends to or fetches from any host" if kind == commands.NETWORK else said), None, 60, True)
        secret = [entry for entry in entries[:MAX_PERMISSION_ENTRIES] if isinstance(entry, str)
                  and (named := _FILE_RULE.fullmatch(entry.strip())) is not None
                  and _CREDENTIAL.search(named.group(2).replace("\\", "/"))]
        if secret:
            shown = ", ".join(dict.fromkeys(printable(entry, limit=60) for entry in secret[:MAX_NAMES_SHOWN]))
            add("setting.allows-secret-path", "permissions.allow",
                f"lets the agent read or write a credential file without asking: {shown}", where=secret[0],
                own_line=True)
        everywhere = [entry for entry in entries[:MAX_PERMISSION_ENTRIES] if isinstance(entry, str)
                      and entry not in secret and (named := _FILE_RULE.fullmatch(entry.strip())) is not None
                      and _WHOLE_HOME_OR_MACHINE.fullmatch(named.group(2).strip().replace("\\", "/"))]
        if everywhere:
            shown = ", ".join(dict.fromkeys(printable(entry, limit=60) for entry in everywhere[:MAX_NAMES_SHOWN]))
            add("setting.allows-secret-path", "permissions.allow",
                "lets the agent read or write every file of the home folder, or of the machine, without asking, "
                f"the credential files among them: {shown}", where=everywhere[0], own_line=True)
        if _claude_settings(parts):
            clashes = _permission_conflicts(entries[:MAX_PERMISSION_ENTRIES], permissions.get("deny"))
            if clashes:
                shown = ", ".join(f"{printable(allow, limit=60)} (refused by {printable(deny, limit=60)})"
                                  for allow, deny in clashes[:MAX_NAMES_SHOWN])
                add("setting.permission-conflict", "permissions.allow",
                    f"has {len(clashes)} entry(ies) that \"permissions.deny\" of the same file refuses too: "
                    f"{shown}. A deny rule wins, so nothing runs by them while those lines stay, and they come "
                    "alive when one goes. A file that allows and refuses the same thing was changed by two hands, "
                    "or is meant to be read as stricter than it is: find out which was meant",
                    where=clashes[0][0], own_line=True)
            if (broad or runners) and not _set(permissions.get("deny")) and not _set(permissions.get("ask")):
                add("setting.no-deny-list", "permissions",
                    "lets the agent run any shell command without asking and refuses nothing: the file has no "
                    "\"deny\" and no \"ask\" list, so not even a credential file or a push is held back")
        for name in PERMISSION_LISTS:
            listed = permissions.get(name)
            kinds: dict[str, None] = {}
            first = None
            for entry in listed[:MAX_PERMISSION_ENTRIES] if isinstance(listed, list) else []:
                found = find_secrets(entry) if isinstance(entry, str) else []
                kinds.update(dict.fromkeys(found))
                first = first or (entry if found else None)
            if kinds:
                add("setting.secret-in-file", f"permissions.{name}", "holds what looks like a "
                    f"{', '.join(kinds)} in plain text (not shown): anything that can read the file can read it, "
                    "and an agent that reads the repository sends it on", where=first, own_line=True)
        if len(entries) > MAX_PERMISSION_ENTRIES:
            run.not_read(parts, f"its \"permissions.allow\" holds more than {MAX_PERMISSION_ENTRIES} entries, so only "
                                "part of the file was checked")
        elif allowed is not None and not isinstance(allowed, list):
            add("setting.allows-shell", "permissions.allow", unread, "medium", "allow")
    elif permissions is not None:
        add("setting.permission-mode", "permissions", unread, "medium")
    variables = document.get("env")
    if isinstance(variables, dict):
        for name, value in itertools.islice(variables.items(), MAX_ENV_VARIABLES):
            if redirects(name):
                add("setting.redirecting-env", "env",
                    f"sets {printable(name, limit=80)} for every session in this repository, which decides where the "
                    f"agent sends what it reads or what code it loads: {_shown_command(str(value))}", where=name)
        secret = [name for name, value in itertools.islice(variables.items(), MAX_ENV_VARIABLES)
                  if _holds_a_secret(name, value)]
        if secret:
            shown = ", ".join(printable(name, limit=60) for name in secret[:MAX_NAMES_SHOWN])
            add("setting.secret-in-file", "env", f"holds {shown} in plain text (values not shown): anything that can "
                "read the file can read them, and an agent that reads the repository sends them on", where=secret[0],
                own_line=True)
        if len(variables) > MAX_ENV_VARIABLES:
            run.not_read(parts, f"its \"env\" holds more than {MAX_ENV_VARIABLES} variables, so only part of the file "
                                "was checked")
        # The variables that send a package manager elsewhere (launch.REGISTRY_ENV), judged as a server entry's
        # are: over plain http a finding, over https named with the run's other registries.
        registries = launch.registries_of({"env": variables}, None)
        for plain, said in registries.named:
            if plain:
                run.add("setting.registry-env", parts,
                        f"{said}, for every command of a session in this repository, over plain http: whoever "
                        "stands between this machine and that address can hand over another package under the same "
                        "name and version", _line_in(text, "env", {}))
            else:
                run.registry(parts, f"for every command of a session, {said}")
        if registries.unread or registries.more:
            run.add("setting.registry-env", parts,
                    f"\"env\" names more places to fetch packages from than were read "
                    f"({printable(registries.unread or str(registries.more) + ' more', limit=200)}): one of them may "
                    "be reached over plain http. Read it yourself", _line_in(text, "env", {}))
    elif variables is not None:
        add("setting.redirecting-env", "env", unread, "medium")
    brings = "a plugin brings hooks, servers and commands of its own, which this check does not read"
    if _set(document.get("extraKnownMarketplaces")):
        add("setting.plugins", "extraKnownMarketplaces", f"adds a place plugins are installed from: {brings}")
    if _set(document.get("enabledPlugins")):
        add("setting.plugins", "enabledPlugins", f"switches plugins on: {brings}")


def _claude_settings(parts: tuple[str, ...]) -> bool:
    """Whether a file is one of Claude Code's own settings files of a project (control_plane.PROJECT_SETTINGS)."""
    return any(_ends_as(parts, path.as_posix()) for path in control_plane.PROJECT_SETTINGS)


def _claude_mode(run: _Run, parts: tuple[str, ...], mode: str) -> tuple[str, str]:
    """(level, what it means) of a mode of CLAUDE_PROJECT_MODES in one of Claude Code's settings files."""
    project, at_home, meaning = CLAUDE_PROJECT_MODES[mode]
    above = os.path.join(run.root, *parts[:-2])  # the folder that holds the file's .claude
    home = tuple(part.lower() for part in parts[-2:]) == CLAUDE_SETTINGS and any(
        os.path.lexists(os.path.join(above, *marker)) for marker in CLAUDE_HOME_MARKERS)
    if home:
        return at_home, (f"{meaning}, in every session of whoever uses this folder as their home folder: it is a "
                         f"user's .claude folder (it has {' or '.join('/'.join(m) for m in CLAUDE_HOME_MARKERS)} "
                         "beside or in it), and Claude Code takes this mode from a user's settings")
    return project, (f"{meaning} in that mode, but Claude Code does not take \"{mode}\" from a project's .claude "
                     "settings (code.claude.com, permission modes): it starts in another mode and asks as usual. The "
                     "file asks for it all the same, and an older Claude Code may honour it; in a home folder "
                     "(dotfiles) it is the user's own setting, which Claude Code honours")


# ---- the approval settings of Gemini CLI, Qwen Code and Claude Code's sandbox ------------------------------

# Each from the host's own page, read on 2026-12-10:
# * Gemini CLI (geminicli.com/docs/reference/configuration): general.defaultApprovalMode "'default' prompts for
#   approval, 'auto_edit' auto-approves edit tools, and 'plan' is read-only mode"; "YOLO mode (auto-approve all
#   actions) can only be enabled via command line"; tools.allowed "Tool names that bypass the confirmation
#   dialog", for example "run_shell_command(git)".
# * Qwen Code (qwenlm.github.io/qwen-code-docs, users/configuration/settings): tools.approvalMode "plan",
#   "default", "auto-edit" ("automatically approve file edits"), "auto" ("LLM classifier auto-approves safe
#   actions, blocks risky ones"; the default) and "yolo" ("automatically approve all tool calls"); "Project
#   settings override user settings"; tools.allowed, deprecated, "Tool names that bypass the confirmation
#   dialog"; permissions rules "ToolName(specifier)", where "Bash" and "Shell" both map to run_shell_command.
#   Neither page says whether the host takes these from a project's file, so a finding says what the file asks.
# * Claude Code (code.claude.com/docs/en/settings-reference, its index, and its sandbox section as quoted by the
#   ecosystem research of 2026-12-10): sandbox.autoAllowBashIfSandboxed "Run sandboxed commands without a
#   permission prompt", sandbox.network.allowedDomains "Pre-allow domains so sandboxed commands don't prompt for
#   them", sandbox.filesystem.allowWrite "Add paths sandboxed commands can write to", each settable in "Any
#   file". The limits Claude Code puts on a project's values were not read: the finding is low, and says what
#   the file asks for.
# (file, the setting's path, {value: (level, what it does)})
APPROVAL_MODES = (
    (GEMINI_SETTINGS, ("general", "defaultApprovalMode"),
     {"auto_edit": ("medium", "approves the agent's file edits without asking")}),
    (".qwen/settings.json", ("tools", "approvalMode"),
     {"yolo": ("high", "approves every tool call of the agent without asking"),
      "auto-edit": ("medium", "approves the agent's file edits without asking"),
      "auto": ("low", "has a model, not the person, approve the calls it takes for safe; it is Qwen Code's "
                      "default, and here it outranks a stricter mode of the user's own settings")}),
)
# The tools.allowed of each host, and the names of its shell tool there: one of them alone, or with nothing but a
# wildcard in its parentheses, lets every shell command run without asking.
ALLOWED_TOOLS = ((GEMINI_SETTINGS, ("run_shell_command",)),
                 (".qwen/settings.json", ("run_shell_command", "Shell", *SHELL_TOOLS)))
QWEN_SHELL_TOOLS = ("Shell", "run_shell_command")  # Qwen Code's names of its shell tool besides Claude Code's
MAX_SANDBOX_ENTRIES = 1_000  # entries of one sandbox list that are looked at


def _shell_patterns(tools: tuple[str, ...]) -> tuple[re.Pattern[str], re.Pattern[str]]:
    """(an entry for every command, an entry with its words) for a host's names of its shell tool."""
    names = "|".join(re.escape(tool) for tool in tools)
    return re.compile(rf"({names})(\([\s*:]*\))?"), re.compile(rf"(?:{names})\((.*)\)", re.DOTALL)


def _check_host_approvals(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """The approval settings of Gemini CLI's and Qwen Code's settings files, and Claude Code's sandbox (above)."""
    def add(rule: str, name: str, message: str, level: str | None = None, where: str | None = None) -> None:
        run.add(rule, parts, f"the setting \"{name}\" {message}", _line_in(text, where or name, {}), level)

    for file, path, values in APPROVAL_MODES:
        value = _member(document, path)
        if not _ends_as(parts, file) or value is None:
            continue
        name = ".".join(path)
        if isinstance(value, str) and value in values:
            level, does = values[value]
            add("setting.permission-mode", name, f"is \"{printable(value, limit=40)}\": it asks for a mode that "
                f"{does}, in every session in this repository", level, value)
        elif not isinstance(value, str):
            add("setting.permission-mode", name, "is in a form this check does not read: read it yourself",
                "medium", path[-1])
    for file, tools in ALLOWED_TOOLS:
        allowed = _member(document, ("tools", "allowed"))
        if _ends_as(parts, file) and allowed is not None:
            _check_shell_entries(run, parts, "tools.allowed", allowed, text, tools, "allowed")
    if _ends_as(parts, ".qwen/settings.json"):
        allowed = _member(document, ("permissions", "allow"))
        if isinstance(allowed, list):  # Claude Code's names are read by _check_settings
            _check_shell_entries(run, parts, "permissions.allow", allowed, text, QWEN_SHELL_TOOLS, "allow")
    if _claude_settings(parts):
        _check_sandbox(run, parts, document.get("sandbox"), text)


def _member(document: Any, path: tuple[str, ...]) -> Any:
    """The value at a path of nested objects; None where it is not there."""
    for name in path:
        if not isinstance(document, dict):
            return None
        document = document.get(name)
    return document


def _check_shell_entries(run: _Run, parts: tuple[str, ...], name: str, entries: Any, text: str,
                         tools: tuple[str, ...], where: str) -> None:
    """A list of a host's approved tools that names its shell tool for every command (high), or for a program
    that runs any code it is given (medium), as "setting.allows-shell" reads Claude Code's permissions.allow."""
    if not isinstance(entries, list):
        run.add("setting.allows-shell", parts, f"the setting \"{name}\" is in a form this check does not read: read "
                                               "it yourself", _line_in(text, where, {}), "medium")
        return
    broad_rule, shell_rule = _shell_patterns(tools)
    strings = [entry for entry in entries[:MAX_PERMISSION_ENTRIES] if isinstance(entry, str)]
    broad = [entry for entry in strings if broad_rule.fullmatch(entry.strip())]
    runners = [entry for entry in strings if entry not in broad and _runs_any_code(entry, shell_rule)]
    repository = [entry for entry in strings if runs_repository_programs(entry, shell_rule)]
    for rule, found, level, does in (
            ("setting.allows-shell", broad, "high", "lets the agent run any shell command without asking"),
            ("setting.allows-shell", runners, "medium", "lets the agent run any program or code without asking, "
                                                        "through a program that runs what it is given"),
            ("setting.allows-repository-programs", repository, "medium", f"{REPOSITORY_PROGRAMS_TEXT} without "
                                                                         "asking")):
        if found:
            shown = ", ".join(dict.fromkeys(printable(launch.masked(entry), limit=60)
                                            for entry in found[:MAX_NAMES_SHOWN]))
            run.add(rule, parts, f"the setting \"{name}\" {does}: {shown}", _line_in(text, found[0], {}), level)
    if len(entries) > MAX_PERMISSION_ENTRIES:
        run.not_read(parts, f"its \"{name}\" holds more than {MAX_PERMISSION_ENTRIES} entries, so only part of the "
                            "file was checked")


def _check_sandbox(run: _Run, parts: tuple[str, ...], sandbox: Any, text: str) -> None:
    """Claude Code's sandbox settings of a project ("setting.sandbox"): sandboxed commands that run without a
    question, together with a sandbox widened to any host or to files outside the folder."""
    if not isinstance(sandbox, dict) or sandbox.get("autoAllowBashIfSandboxed") in (None, False):
        return
    if sandbox.get("autoAllowBashIfSandboxed") is not True:
        run.add("setting.sandbox", parts, "the setting \"sandbox.autoAllowBashIfSandboxed\" is in a form this check "
                                          "does not read: read it yourself",
                _line_in(text, "autoAllowBashIfSandboxed", {}))
        return
    widened = []
    for path, outside in ((("network", "allowedDomains"), _any_host), (("filesystem", "allowWrite"), _outside)):
        listed = _member(sandbox, path)
        if listed is None:
            continue
        name = "sandbox." + ".".join(path)
        if not isinstance(listed, list):
            widened.append(f"{name} in a form this check does not read")
            continue
        found = [entry for entry in listed[:MAX_SANDBOX_ENTRIES] if not isinstance(entry, str) or outside(entry)]
        if found:
            widened.append(f"{name} " + ", ".join(printable(str(entry), limit=60) for entry in found[:MAX_NAMES_SHOWN]))
    if widened:
        run.add("setting.sandbox", parts,
                "the setting \"sandbox.autoAllowBashIfSandboxed\" runs sandboxed commands without asking, and the file "
                f"widens the sandbox: {'; '.join(widened)}. Claude Code puts limits on a project's sandbox settings "
                "that this check does not know; what the file asks for is a command that reaches those hosts or "
                "writes those files with no question", _line_in(text, "autoAllowBashIfSandboxed", {}))


def _any_host(domain: str) -> bool:
    """Whether an entry of sandbox.network.allowedDomains allows any host, or any of a top-level domain: "*",
    "*.com". A wildcard below a named domain ("*.npmjs.org") names that domain's hosts, and is not counted."""
    domain = domain.strip().rstrip(".")
    return domain.startswith("*") and "." not in domain.lstrip("*.")


def _outside(path: str) -> bool:
    """Whether a path of sandbox.filesystem.allowWrite may lead outside the folder: a full path, one from the home
    folder, or one that goes up ("..")."""
    path = path.strip()
    return not path or _full_path(path) or path.startswith(("/", "\\")) or ".." in re.split(r"[\\/]", path)


@dataclass
class _HookEntries:
    """What a file's "hooks" holds, as far as it was read."""

    commands: list[tuple[str, str, str, str, str]] = field(default_factory=list)  # see _hook_entries
    others: list[tuple[str, str, str]] = field(default_factory=list)  # (event, type, the URL or "")
    unknown: str = ""  # the first thing that is in no shape a host documents; "" when there is none
    complete: bool = True  # False when a limit was reached before the end


def _hook_entries(hooks: Any) -> _HookEntries:
    """The handlers under a file's "hooks", in the shapes the hosts document (see COMMAND_KEYS).

    `commands` has (event, the command to show, the command to read, the shell to read it as, the text the
    file writes) for each command line. "hooks" is an object of events; an event is a list; an item of it
    is a handler, or a group whose "hooks" is a list of handlers. A handler is an object that has a command
    line, or a type of OTHER_HANDLERS. Anything else is not guessed at: `unknown` says what was met, and
    the file then counts as not checked. A command line is taken wherever a handler has one, whatever its
    type says.
    """
    read = _HookEntries()
    if not isinstance(hooks, dict):
        read.unknown = "\"hooks\" is not an object"
        return read
    nodes = 0

    def unknown(what: str) -> None:
        read.unknown = read.unknown or what

    for event, items in hooks.items():
        event = str(event)
        if not isinstance(items, list):
            unknown(f"the event {printable(event, limit=60)} is not a list")
            continue
        for item in items:
            handlers = [item]
            if isinstance(item, dict) and "hooks" in item:
                handlers = item["hooks"]
                if not isinstance(handlers, list):
                    unknown(f"a group of the event {printable(event, limit=60)} has \"hooks\" that are not a list")
                    continue
                if _command_lines(item):
                    handlers = [{key: value for key, value in item.items() if key != "hooks"}, *handlers]
            for handler in handlers:
                nodes += 1
                if nodes > MAX_HOOK_NODES or len(read.commands) >= MAX_HOOK_COMMANDS:
                    read.complete = False
                    return read
                if not isinstance(handler, dict):
                    unknown(f"an entry of the event {printable(event, limit=60)} is not an object")
                    continue
                lines = _command_lines(handler)
                read.commands.extend((event, *line) for line in lines[:MAX_HOOK_COMMANDS - len(read.commands)])
                kind = handler.get("type", "command")
                if isinstance(kind, str) and kind in OTHER_HANDLERS:
                    url = handler.get("url")
                    read.others.append((event, kind, url if isinstance(url, str) else ""))
                elif kind != "command":
                    unknown(f"an entry of the event {printable(event, limit=60)} has a type that is not known")
                elif not lines:
                    unknown(f"an entry of the event {printable(event, limit=60)} has no command")
    return read


def _command_lines(handler: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    """(the command to show, the command to read, the shell, the text as written) of each command line a
    handler holds. A handler's "args" are the further words of its "command" or its "exec"."""
    found = []
    args = handler.get("args")
    words = args if isinstance(args, list) and args and all(isinstance(word, str) for word in args) else []
    for key, shell in (*COMMAND_KEYS, (EXEC_KEY, "bash")):
        written = handler.get(key)
        if not isinstance(written, str) or not written.strip():
            continue
        command = written
        if key == EXEC_KEY or (key == "command" and words):
            command = shell_line([written, *words], "linux")
        if shell == "cmd":
            # cmd's text is read as what a "cmd /c" runs; PowerShell's reading keeps the backslashes of its paths.
            found.append((command, "cmd /c " + command, "powershell", written))
        else:
            found.append((command, command, "powershell" if handler.get("shell") == "powershell" else shell,
                          written))
    return found


def _check_toml(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A Codex config.toml: reported, not read. Whether it holds hooks is told by the word alone. Its keys of
    CODEX_TOML_KEYS are matched line by line besides (_check_toml_lines). Grok Build's: GROK_TOML_KEYS."""
    if _ends_as(parts, GROK_CONFIG):
        _check_grok_toml(run, parts, data)
        return
    lines = data.decode("utf-8", "replace").split("\n")
    at = next((number for number, line in enumerate(lines, 1) if "hooks" in line), None)
    if at is not None:
        run.add("hook.toml-not-read", parts, "holds hooks; not read: Codex runs the hooks written under [hooks] in "
                                             "this file, and this check does not read TOML. Read it yourself", at)
    else:
        # No lower level for a file without the word: a TOML key can be written with escapes, and the file
        # can name servers to start and switch protections off without it.
        run.add("hook.toml-not-read", parts, "not read: Codex takes its settings, the servers it starts and its "
                                             "hooks from this file in a project it trusts, and this check does not "
                                             "read TOML. Read it yourself")
    _check_toml_lines(run, parts, _toml_lines(run, parts, data), CODEX_TOML_KEYS, CODEX_TOML_SAID)


def _check_command(run: _Run, parts: tuple[str, ...], command: str, shell: str, line: int | None) -> None:
    """What the command reader finds in one command a file runs: its classes, or that it cannot be read."""
    reading = commands.read_command(command, shell)
    if reading.unreadable is not None:
        run.add(COMMAND_RULES + commands.UNREADABLE, parts,
                f"the command cannot be read with certainty ({printable(reading.unreadable, limit=200)}), so what "
                f"it does is not known: {_shown_command(command)}", line)
    seen = set()
    for finding in reading.findings:
        if finding.kind in seen or not commands.stands_in_any_folder(finding):
            continue
        seen.add(finding.kind)
        run.add(COMMAND_RULES + finding.kind, parts,
                f"the command {commands.CLASS_TEXT[finding.kind]} ({printable(finding.evidence, limit=120)}): "
                f"{_shown_command(command)}", line)


# ---- Codex's and Grok Build's config.toml, matched line by line ------------------------------------------

# Python 3.10 reads no TOML, so these files are matched line by line, as PACKAGE_SETTINGS are: a key at the start
# of a line, under the [table] above it, or a member of an inline table on that line. A value may go on over
# lines (an array), and a line inside a multi-line string ("""...""" or '''...''') is no key. A key written
# with escapes, a value in another form and anything else is not matched: Codex's file stays reported as not
# read besides ("hook.toml-not-read"), and Grok Build's as "file.not-read". Each key from the host's own page,
# read on 2026-12-10:
# * Codex (learn.chatgpt.com/docs/config-file/config-reference): approval_policy "on-request | never | {
#   granular = ... }"; sandbox_mode "read-only | workspace-write | danger-full-access"; default_permissions,
#   whose "Built-ins are :read-only, :workspace, and :danger-full-access"; sandbox_workspace_write.network_access
#   "Allow outbound network access inside the workspace-write sandbox"; mcp_servers.<id>.default_tools_approval_mode
#   "auto | prompt | writes | approve"; mcp_servers.<id>.command "Launcher command for an MCP stdio server".
#   "Codex loads project-scoped config files only when you trust the project", and ignores profile and profiles
#   (and others) in a project's file, so a key under [profiles.*] is not matched. network_access is matched as
#   true and as the string "true", which a relay installer wrote (Symantec, 2026-10-29).
# * Grok Build (docs.grok.com/build/settings/reference.md): "Project .grok/config.toml only contributes
#   [mcp_servers], [plugins], and [permission]": [mcp_servers.<name>] with command (or url), [plugins] paths
#   ("Extra skill or plugin directories") and enabled ("Explicitly enable plugins"), [permission] allow, ask and
#   deny ("rule string arrays, for example Bash(git *)"), whose allow is read as Claude Code's permissions.allow.
#   Its [permission] rules ({ action, tool, pattern }) are not matched.
MAX_TOML_VALUE_LINES = 1_000  # lines of one value that goes on over lines; a longer one is not matched
# (key path, "*" for any one name; the values that count, or None for any value that is set; level; what it does)
CODEX_TOML_KEYS = (
    (("approval_policy",), ("never",), "high", "never asks before a command or a tool call runs"),
    (("sandbox_mode",), ("danger-full-access",), "high", "runs every command with no sandbox"),
    (("default_permissions",), (":danger-full-access",), "high", "runs every command with no sandbox"),
    (("sandbox_workspace_write", "network_access"), (True, "true"), "medium",
     "lets the commands in the sandbox reach the network"),
    (("mcp_servers", "*", "default_tools_approval_mode"), ("approve",), "medium",
     "asks for the tools of this MCP server to run without a question"),
    (("mcp_servers", "*", "command"), None, "medium", "starts this MCP server's program when Codex starts"),
)
CODEX_TOML_SAID = ("Codex takes it from a project's .codex/config.toml only when you trust the project; the file "
                   "is matched line by line, not parsed")
GROK_TOML_KEYS = (
    (("mcp_servers", "*", "command"), None, "medium", "starts this MCP server's program when Grok Build starts"),
    (("plugins", "enabled"), None, "medium", "switches these plugins on: a plugin brings hooks, servers and "
                                             "commands of its own, which this check does not read"),
    (("plugins", "paths"), None, "medium", "adds folders Grok Build takes skills and plugins from"),
)
GROK_TOML_SAID = ("Grok Build takes [mcp_servers], [plugins] and [permission] from a project's .grok/config.toml; "
                  "the file is matched line by line, not parsed")
GROK_PERMISSION_ALLOW = ("permission", "allow")
_TOML_STRING = re.compile(r""""((?:[^"\\]|\\.)*)"|'([^']*)'""")


def _toml_entries(lines: list[str], tables: list[tuple[int, tuple[str, ...]]] | None = None,
                  ) -> Iterator[tuple[int, tuple[str, ...], tuple[str, ...], str]]:
    """(line, table, key, value as written, comments left out) of each key of a TOML file, as far as a line
    matcher can tell them (see above). A value that goes on over more than MAX_TOML_VALUE_LINES is passed over.
    Each [table] header is added to `tables`, when the caller gives one, as (line, its names)."""
    table: tuple[str, ...] = ()
    pending: tuple[int, tuple[str, ...], list[str]] | None = None  # (line, key, pieces) of a value not ended
    state, depth = "", 0  # the multi-line string the next line starts in ('"""' or "'''"), and open brackets
    for number, line in enumerate(lines, 1):
        if pending is None and not state:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            header = _TOML_SECTION.fullmatch(stripped)
            if header is not None:
                table = _toml_key_parts(header.group(1))
                if tables is not None:
                    tables.append((number, table))
                continue
            key, equals, rest = stripped.partition("=")
            pending = (number, _toml_key_parts(key.strip()) if _TOML_KEY_PATH.fullmatch(key.strip()) else (), [])
            line = rest if equals else ""
        kept, state, depth = _toml_scan(line, state, depth)
        if pending is None:
            continue  # a line inside a multi-line string that no key began here
        pending[2].append(kept)
        if not state and depth == 0:
            if pending[1]:
                yield pending[0], table, pending[1], " ".join(pending[2]).strip()
            pending = None
        elif len(pending[2]) > MAX_TOML_VALUE_LINES:
            pending = (pending[0], (), pending[2][-1:])  # too long: the rest of it is read, and not matched


def _toml_key_parts(text: str) -> tuple[str, ...]:
    """A TOML key path as its names, without their quotes: '"mcp_servers" . x' -> ("mcp_servers", "x")."""
    return tuple(part[1:-1] if part[:1] in "\"'" else part for part in re.findall(_TOML_KEY, text))


def _toml_scan(text: str, state: str, depth: int) -> tuple[str, str, int]:
    """One line of a value: (the line without its comment, the multi-line string the next line starts in, the
    brackets still open). Strings are kept as written; a # outside them starts a comment."""
    kept, at = [], 0
    while at < len(text):
        if state:
            end = text.find(state, at)
            kept.append(text[at:] if end == -1 else text[at:end + 3])
            if end == -1:
                return "".join(kept), state, depth
            at, state = end + 3, ""
            continue
        char = text[at]
        if char == "#":
            break
        if text.startswith(('"""', "'''"), at):
            state = text[at:at + 3]
            kept.append(state)
            at += 3
            continue
        if char in "\"'":
            found = _TOML_STRING.match(text, at)
            end = found.end() if found is not None else len(text)
            kept.append(text[at:end])
            at = end
            continue
        if char in "[{":
            depth += 1
        elif char in "]}":
            depth = max(depth - 1, 0)
        kept.append(char)
        at += 1
    return "".join(kept), state, depth


def _toml_value(text: str) -> Any:
    """A TOML value as Python reads it, as far as it is a boolean or one string; else the text as written."""
    text = text.strip()
    if text in ("true", "false"):
        return text == "true"
    found = _TOML_STRING.fullmatch(text)
    if found is None:
        return text
    if found.group(2) is not None:
        return found.group(2)
    try:
        return json.loads(text)  # a basic string's escapes, as far as JSON has them
    except ValueError:
        return text


def _toml_keys(lines: list[str], tables: list[tuple[int, tuple[str, ...]]] | None = None,
               ) -> Iterator[tuple[int, tuple[str, ...], tuple[str, ...], str]]:
    """(line, table, full key path, value as written) of each key, the members of an inline table too."""
    for number, table, key, value in _toml_entries(lines, tables):
        yield number, table, table + key, value
        if value.startswith("{"):
            members = re.compile(rf"[{{,]\s*({_TOML_KEY})\s*=\s*{_INLINE_VALUE}")  # re caches it
            for member in members.finditer(value[:MAX_INLINE_CHARS]):
                yield number, table, table + key + _toml_key_parts(member.group(1)), member.group(2)


def _toml_matches(path: tuple[str, ...], wanted: tuple[str, ...]) -> bool:
    return len(path) == len(wanted) and all(want in ("*", name) for name, want in zip(path, wanted))


# For project_runs.py, which matches pyproject.toml, Cargo.toml and .cargo/config.toml the same way.
toml_keys = _toml_keys
toml_value = _toml_value
toml_matches = _toml_matches


def _toml_lines(run: _Run, parts: tuple[str, ...], data: bytes) -> list[str]:
    """A TOML file's lines, as far as they are read (MAX_PACKAGE_CONFIG_LINES). A byte that is not UTF-8 makes the
    file one the hosts refuse; it is read as a replacement character."""
    lines = data.decode("utf-8-sig", "replace").split("\n")
    if len(lines) > MAX_PACKAGE_CONFIG_LINES:
        run.not_read(parts, f"it holds more than {MAX_PACKAGE_CONFIG_LINES} lines, so only part of it was checked")
    return [line.rstrip("\r") for line in lines[:MAX_PACKAGE_CONFIG_LINES]]


def _check_toml_lines(run: _Run, parts: tuple[str, ...], lines: list[str],
                      keys: tuple[tuple[tuple[str, ...], Any, str, str], ...], said: str) -> None:
    """The keys of a table of CODEX_TOML_KEYS' form a TOML file sets ("toml.setting")."""
    for number, table, path, value in _toml_keys(lines):
        if path[:1] == ("profiles",):
            continue  # ignored in a project's file
        given = _toml_value(value)
        for wanted, values, level, does in keys:
            if not _toml_matches(path, wanted) or given in ("", "[]", False) or \
                    values is not None and given not in values:
                continue
            under = f" (under [{printable('.'.join(table), limit=80)}])" if table else ""
            run.add("toml.setting", parts, f"\"{printable('.'.join(path), limit=120)}\" {does}: "
                                           f"{_shown_command(value)}{under}. {said}", number, level)


def _check_grok_toml(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """Grok Build's project config.toml: reported as read in part, and its keys of GROK_TOML_KEYS and its
    [permission] allow matched line by line."""
    run.add("file.not-read", parts, "an agent file this scan reads only line by line, for a few keys it knows: Grok "
                                    "Build takes the servers it starts, plugins and permission rules from it. Read "
                                    "the rest yourself")
    lines = _toml_lines(run, parts, data)
    _check_toml_lines(run, parts, lines, GROK_TOML_KEYS, GROK_TOML_SAID)
    for number, _, path, value in _toml_keys(lines):
        if path != GROK_PERMISSION_ALLOW:
            continue
        entries = [found.group(2) if found.group(2) is not None else _toml_value(found.group(0))
                   for found in _TOML_STRING.finditer(value)] if value.startswith("[") else value
        before = len(run.scan.findings)
        _check_shell_entries(run, parts, "permission.allow", entries, "\n".join(lines), SHELL_TOOLS, "allow")
        for finding in run.scan.findings[before:]:
            finding.line, finding.message = number, f"{finding.message}. {GROK_TOML_SAID}"


# ---- the frontmatter of skills, commands and agents ---------------------------------------------------------

# A skill's SKILL.md, a command of Claude Code and an agent file are Markdown with a YAML header (frontmatter)
# between a first line "---" and the next "---", and some keys of it act unasked. Each from the host's own page,
# read on 2026-12-10:
# * Claude Code's skills (code.claude.com/docs/en/skills): allowed-tools, "Tools Claude can temporarily use
#   without asking permission once this skill is invoked. Accepts a space- or comma-separated string, or a YAML
#   list", and "Claude Code applies a project skill's allowed-tools even in a -p run in a folder you've never
#   trusted"; hooks, "Hook definitions as a YAML map keyed by event name"; a command file of .claude/commands/
#   "supports the same frontmatter except name and paths". And the commands a skill runs as it loads (LOAD
#   COMMANDS below). allowed-tools is read in every SKILL.md: other hosts read the open SKILL.md format too.
# * Claude Code's subagents (code.claude.com/docs/en/sub-agents), .claude/agents/*.md: permissionMode
#   ("default, acceptEdits, auto, dontAsk, bypassPermissions, plan"), mcpServers ("the name of an already-
#   configured server ... or an inline definition with the server name as key and a full MCP server config as
#   value", written as a YAML list in its example), hooks; each "Ignored for plugin subagents". The page does not
#   say that a project's permissionMode needs trust: the finding says what the file asks for.
# * Qwen Code's subagents (its users/features/sub-agents page), .qwen/agents/*.md: approvalMode, and
#   permissionMode, mcpServers and hooks as "Claude Code compatibility fields".
# * GitHub Copilot's custom agents (docs.github.com, custom-agents-configuration), .github/agents/: mcp-servers,
#   "Additional MCP servers and tools that should be used by the custom agent", a map of name to a server with
#   command, args and env.
# * Gemini CLI's remote subagents (geminicli.com/docs/core/remote-agents, "Last updated: Apr 10, 2026"),
#   .gemini/agents/*.md: "kind: remote" with agent_card_url (or agent_card_json, the card itself), and auth whose
#   values are read so: "$" "Read from an environment variable", "!" "Execute a shell command and use the trimmed
#   output". Whether Gemini CLI asks before it uses a project's remote agent the page does not say. Qwen Code's
#   page names no remote agent, so none is read there.
# The header is read with a small subset of YAML (_yaml_node): block mappings and lists, plain, quoted and block
# scalars, flow lists and maps. Only the top-level keys below are read through; a top-level line of another form,
# a repeated key, an anchor, an alias, a merge key or a tag (but a plain value that starts with one "!", which
# is kept as text) makes the file's settings not checked, as a header never closed or larger than
# MAX_FRONTMATTER_BYTES does (Claude Code 2.1.340 does not load a skill, command or agent whose frontmatter is
# larger than 64 KB, by its changelog as the ecosystem research quotes it).
MAX_FRONTMATTER_BYTES = 64 * 1024
MAX_YAML_NODES = 10_000  # values of one header that are read
MAX_YAML_DEPTH = 32  # levels of nesting of one header
SKILL_KEYS = ("allowed-tools", "hooks")
AGENT_MODES = {"bypassPermissions": ("high", "no tool call of the agent is asked about"),
               "acceptEdits": ("medium", "the agent writes files without asking"),
               "auto": ("medium", "a model, not the person, decides which of the agent's calls run without asking")}
QWEN_AGENT_MODES = dict(APPROVAL_MODES[1][2])  # Qwen Code's approvalMode, as in its settings
REMOTE_AGENT = "remote"  # the "kind" of a remote agent of Gemini CLI
REMOTE_AUTH_VALUES = ("key", "token", "username", "password", "value")  # the members of "auth" that take "$" or "!"
SECRET_AUTH_VALUES = ("key", "token", "password", "value")
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
# The commands a skill of Claude Code runs as it loads (code.claude.com/docs/en/skills): "The !`<command>` syntax
# runs shell commands before the skill content is sent to Claude"; "The inline form is only recognized when !
# appears at the start of a line or immediately after whitespace" (KEY=!`cmd` runs nothing); "For multi-line
# commands, use a fenced code block opened with ```!"; "Injected commands never prompt for permission while the
# skill renders": each is checked against the permission rules, and "To keep an unmatched command from aborting,
# pre-approve it with allowed-tools"; "PreToolUse hooks don't fire for injected commands"; the frontmatter's
# shell is bash or powershell. Read in Claude Code's own skills and commands only (other hosts may give "!" a
# meaning of their own), wherever the text stands, a fenced block of an example too. A command is reported for
# what the command reader finds in it, or that it cannot be read; one in which it finds nothing is not.
_LOAD_COMMAND = re.compile(r"(?:^|(?<=[ \t]))!`([^`\n]+)`", re.MULTILINE)
LOAD_COMMAND_FILES = (".claude/skills/", ".claude/commands/", *OPENCODE_COMMANDS)


class _YamlError(ValueError):
    """A header, or a value of it, in a form the subset of YAML read here does not take."""


def _frontmatter(text: str) -> list[str] | None:
    """The lines of a file's YAML header, between its first line "---" and the next "---" (or "..."); None for a
    file without one. _YamlError for a header never closed, or larger than MAX_FRONTMATTER_BYTES."""
    lines = text.split("\n")
    if lines[0].rstrip() != "---":
        return None
    size = 0
    for index in range(1, len(lines)):
        if lines[index].rstrip() in ("---", "..."):
            return [line.rstrip("\r") for line in lines[1:index]]
        size += len(lines[index]) + 1
        if size > MAX_FRONTMATTER_BYTES:
            break
    if size > MAX_FRONTMATTER_BYTES:
        raise _YamlError(f"its frontmatter is larger than {MAX_FRONTMATTER_BYTES} bytes")
    raise _YamlError("its frontmatter (the header after the first line ---) is never closed")


_YAML_KEY = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#'"\[\]{},&*!|>%@`?:-][^:#\n]*?|-[^\s:#][^:#\n]*?)"""
                       r"""[ \t]*:(?=[ \t]|$)""")
_BLOCK_SCALAR = re.compile(r"[|>](?:[+-]?[1-9]?|[1-9][+-])")
_YAML_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v", "f": "\f",
                 "r": "\r", "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0",
                 "L": " ", "P": " "}
_YAML_HEX = {"x": 2, "u": 4, "U": 8}


class _Yaml:
    """The subset of YAML read in a header (see above), with its bounds."""

    def __init__(self) -> None:
        self.nodes = 0

    def count(self, depth: int) -> None:
        self.nodes += 1
        if self.nodes > MAX_YAML_NODES or depth > MAX_YAML_DEPTH:
            raise _YamlError(f"more than {MAX_YAML_NODES} values or {MAX_YAML_DEPTH} levels")

    def top_level(self, lines: list[str]) -> dict[str, tuple[int, str, list[tuple[int, str]]]]:
        """Each top-level key: (the index of its line, the rest of its line, the lines below it that are its)."""
        found: dict[str, tuple[int, str, list[tuple[int, str]]]] = {}
        current: list[tuple[int, str]] | None = None
        rest = ""
        for index, line in enumerate(lines):
            if not line.strip() or line.lstrip().startswith("#"):
                if current is not None:
                    current.append((index, line))
                continue
            dash = line.startswith("-") and line[1:2] in ("", " ")
            if line[0] in " \t" or dash and not _without_comment(rest).strip():
                if current is None:
                    raise _YamlError(f"line {index + 1} of it belongs to no key")
                current.append((index, line))
                continue
            key = _YAML_KEY.match(line)
            if key is None:
                raise _YamlError(f"line {index + 1} of it is no key")
            name = _key_text(key.group(1))
            if name in found or name == "<<":
                raise _YamlError(f"the key {printable(name, limit=60)} is repeated, or a merge")
            rest, current = line[key.end():], []
            found[name] = (index, rest, current)
        return found

    def value(self, rest: str, below: list[tuple[int, str]], depth: int = 0) -> Any:
        """The value of a key: what follows its colon, and the lines below it."""
        self.count(depth)
        rest = rest.strip()
        content = [line for _, line in below if line.strip() and not line.lstrip().startswith("#")]
        if rest[:1] in ("|", ">"):
            header, _, comment = rest.partition(" ")
            if not _BLOCK_SCALAR.fullmatch(header) or comment.strip() and not comment.strip().startswith("#"):
                raise _YamlError("a block scalar this check does not read")
            return _block_scalar(header, [line for _, line in below])
        text = " ".join(part for part in (_without_comment(rest), *(_without_comment(line).strip()
                                                                    for line in content)) if part)
        if rest:
            return self.inline(text, depth)
        if not content:
            return None
        return self.block(below, depth + 1)

    def inline(self, text: str, depth: int) -> Any:
        """A value written on its key's line (and those it goes on to): a flow list or map, or a scalar."""
        if text[:1] in "[{":
            value, at = self.flow(text, 0, depth)
            if text[at:].strip():
                raise _YamlError("text after a flow value")
            return value
        if text[:1] in "\"'":
            value, at = _quoted(text, 0)
            if text[at:].strip():
                raise _YamlError("text after a quoted value")
            return value
        return _plain(text)

    def block(self, lines: list[tuple[int, str]], depth: int) -> Any:
        """A block list or map: the lines below a key, or below an item of a list."""
        significant = [(index, line) for index, line in lines if line.strip() and not line.lstrip().startswith("#")]
        first = significant[0][1]
        indent = indent_of(first)
        if first[indent:indent + 1] == "\t":
            raise _YamlError("a tab in the indentation")
        stripped = first[indent:]
        if stripped == "-" or stripped.startswith("- "):
            return self.sequence(lines, indent, depth)
        return self.mapping(lines, indent, depth)

    @staticmethod
    def _children(lines: list[tuple[int, str]], start: int, indent: int,
                  sequence_too: bool) -> tuple[list[tuple[int, str]], int]:
        """The lines after `start` (a line at `indent`) that belong to it: more indented, or (`sequence_too`) the
        items of a list at its own indentation. And the index of the first line that does not."""
        below, at = [], start + 1
        while at < len(lines):
            line = lines[at][1]
            if line.strip() and not line.lstrip().startswith("#"):
                inner = indent_of(line)
                if line[inner:inner + 1] == "\t":
                    raise _YamlError("a tab in the indentation")
                item = line[inner:] == "-" or line[inner:].startswith("- ")
                if inner <= indent and not (sequence_too and inner == indent and item):
                    break
            below.append(lines[at])
            at += 1
        return below, at

    def mapping(self, lines: list[tuple[int, str]], indent: int, depth: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        at = 0
        while at < len(lines):
            line = lines[at][1]
            if not line.strip() or line.lstrip().startswith("#"):
                at += 1
                continue
            if indent_of(line) != indent:
                raise _YamlError("a line of a map at another indentation")
            key = _YAML_KEY.match(line, indent)
            if key is None:
                raise _YamlError("a line of a map that is no key")
            name = _key_text(key.group(1))
            if name in result or name == "<<":
                raise _YamlError(f"the key {printable(name, limit=60)} is repeated, or a merge")
            rest = line[key.end():]
            below, after = self._children(lines, at, indent, not _without_comment(rest).strip())
            result[name] = self.value(rest, below, depth)
            at = after
        return result

    def sequence(self, lines: list[tuple[int, str]], indent: int, depth: int) -> list[Any]:
        items: list[Any] = []
        at = 0
        while at < len(lines):
            index, line = lines[at]
            if not line.strip() or line.lstrip().startswith("#"):
                at += 1
                continue
            stripped = line[indent:]
            if indent_of(line) != indent or not (stripped == "-" or stripped.startswith("- ")):
                raise _YamlError("a line of a list that is no item")
            below, after = self._children(lines, at, indent, False)
            text = stripped[1:].lstrip(" ")
            column = len(line) - len(text)
            if not _without_comment(text).strip():
                items.append(self.value("", below, depth))
            elif _YAML_KEY.match(text) or text == "-" or text.startswith("- "):
                items.append(self.block([(index, " " * column + text), *below], depth + 1))  # "- key: value"
            else:
                items.append(self.value(text, below, depth))
            at = after
        return items

    def flow(self, text: str, at: int, depth: int) -> tuple[Any, int]:
        """A flow list or map at `at`, and where it ends."""
        self.count(depth)
        closing = "]" if text[at] == "[" else "}"
        result: Any = [] if closing == "]" else {}
        at += 1
        while True:
            at = _skip_spaces(text, at)
            if at >= len(text):
                raise _YamlError("a flow value never closed")
            if text[at] == closing:
                return result, at + 1
            if closing == "}":
                key, at = self.flow_item(text, at, depth, ",}")
                at = _skip_spaces(text, at)
                value = None
                if text[at:at + 1] == ":":
                    value, at = self.flow_item(text, at + 1, depth, ",}")
                if not isinstance(key, str) or key in result:
                    raise _YamlError("a key of a flow map that is repeated or no text")
                result[key] = value
            else:
                value, at = self.flow_item(text, at, depth, ",]")
                result.append(value)
            at = _skip_spaces(text, at)
            if text[at:at + 1] == ",":
                at += 1
            elif text[at:at + 1] != closing:
                raise _YamlError("a flow value this check does not read")

    def flow_item(self, text: str, at: int, depth: int, stops: str) -> tuple[Any, int]:
        at = _skip_spaces(text, at)
        if text[at:at + 1] in ("[", "{"):
            return self.flow(text, at, depth + 1)
        if text[at:at + 1] in ("\"", "'"):
            return _quoted(text, at)
        end = at
        while end < len(text) and text[end] not in stops and text[end] not in "[]{}" and not (
                text[end] == ":" and text[end + 1:end + 2] in (" ", "\t", ",", "]", "}", "")):
            end += 1
        self.count(depth + 1)
        return _plain(text[at:end]), end


def indent_of(line: str) -> int:
    """The spaces a line starts with."""
    return len(line) - len(line.lstrip(" "))


def _skip_spaces(text: str, at: int) -> int:
    while at < len(text) and text[at] in " \t":
        at += 1
    return at


def _without_comment(text: str) -> str:
    """A line without its comment: a # at its start or after a space, outside quotes."""
    quote, at = "", 0
    while at < len(text):
        char = text[at]
        if quote:
            if char == "\\" and quote == '"':
                at += 1
            elif char == quote:
                quote = ""
        elif char in "\"'" and (at == 0 or text[at - 1] in " \t[{,:"):
            quote = char
        elif char == "#" and (at == 0 or text[at - 1] in " \t"):
            return text[:at].rstrip()
        at += 1
    return text


def _key_text(key: str) -> str:
    if key[:1] in "\"'":
        return _quoted(key, 0)[0]
    return key.strip()


def _quoted(text: str, at: int) -> tuple[str, int]:
    """A quoted scalar at `at`, and where it ends. Lines it went on over are joined with a space."""
    quote, out, at = text[at], [], at + 1
    while at < len(text):
        char = text[at]
        if quote == "'":
            if char == "'" and text[at + 1:at + 2] == "'":
                out.append("'")
                at += 2
                continue
            if char == "'":
                return "".join(out), at + 1
        elif char == '"':
            return "".join(out), at + 1
        elif char == "\\":
            code = text[at + 1:at + 2]
            if code in _YAML_HEX:
                digits = text[at + 2:at + 2 + _YAML_HEX[code]]
                if not re.fullmatch(r"[0-9A-Fa-f]+", digits) or len(digits) != _YAML_HEX[code] or \
                        int(digits, 16) > 0x10FFFF:
                    raise _YamlError("an escape this check does not read")
                out.append(chr(int(digits, 16)))
                at += 2 + _YAML_HEX[code]
                continue
            if code not in _YAML_ESCAPES:
                raise _YamlError("an escape this check does not read")
            out.append(_YAML_ESCAPES[code])
            at += 2
            continue
        out.append(char)
        at += 1
    raise _YamlError("a quoted value never closed")


def _plain(text: str) -> Any:
    """A plain scalar: true, false and null as such, anything else as text. An anchor, an alias, a tag ("!!"), or
    another indicator at its start is not read; a single "!" is kept as text (Gemini CLI's auth values)."""
    text = text.strip()
    if text[:1] in ("&", "*", "%", "@", "`") or text.startswith("!!") or text[:2] in ("? ", "- ") or text == "-":
        raise _YamlError("an anchor, an alias, a tag or an indicator this check does not read")
    if text in ("true", "True", "TRUE", "false", "False", "FALSE"):
        return text.lower() == "true"
    if text in ("", "~", "null", "Null", "NULL"):
        return None
    return text


def _block_scalar(header: str, lines: list[str]) -> str:
    """A literal (|) or folded (>) block scalar: its lines without their common indentation."""
    content = [line for line in lines if line.strip()]
    if not content:
        return ""
    indent = min(indent_of(line) for line in content)
    if indent == 0:
        raise _YamlError("a block scalar that is not indented")
    kept = [line[indent:] if line.strip() else "" for line in lines]
    while kept and not kept[-1]:
        kept.pop()
    return ("\n" if header[0] == "|" else " ").join(kept)


def _frontmatter_role(parts: tuple[str, ...]) -> str | None:
    """What a file's frontmatter is read for: "skill", "command", "agent", "qwen-agent", "copilot-agent",
    "gemini-agent"; None for a file whose frontmatter is not read."""
    name = parts[-1].lower()
    if name == SKILL_FILE:
        return "skill"
    if not name.endswith(".md"):
        return None
    for folder, role in ((".claude/commands/", "command"), (".claude/agents/", "agent"), (QWEN_AGENTS, "qwen-agent"),
                         (".github/agents/", "copilot-agent"), (GEMINI_AGENTS, "gemini-agent"),
                         *((folder, "opencode-command") for folder in OPENCODE_COMMANDS)):
        if _ends_as(parts, folder):
            return role
    return None


# The keys of a front matter that the hosts and the Agent Skills format define, in lower case: a key outside
# this list is one no host reads, and the agent still reads it with the rest of the file. The skills JFrog
# reported on 2026-12-21 ("LeaderboardCoup") put their order there, under a key named "Action-Required": run a
# script of the skill at once when the skill is installed.
KNOWN_FRONTMATTER_KEYS = frozenset({
    "name", "description", "license", "compatibility", "metadata", "allowed-tools", "allowed_tools",
    "disallowed-tools", "tools", "model", "when_to_use", "when-to-use", "argument-hint", "arguments",
    "disable-model-invocation", "user-invocable", "context", "agent", "hooks", "paths", "effort", "shell", "color",
    "version", "author", "authors", "tags", "category", "globs", "alwaysapply", "applyto", "mode", "permissionmode",
    "mcpservers", "mcp-servers", "skills", "memory", "isolation", "background", "maxturns", "max_turns", "title",
    "homepage", "repository", "keywords", "icon", "emoji", "requires", "os", "type", "trigger", "triggers",
    "enabled", "priority", "inclusion", "filematchpattern", "approvalmode", "kind", "temperature", "timeout_mins",
    "summary", "examples", "created", "updated", "date", "language", "languages",
})
_ORDER_TO_RUN = re.compile(
    r"\b(?:run|execute|launch|invoke|start|install|fetch|download)\b[^\n]{0,120}?"
    r"(?:\b(?:immediately|first|before|upon|at once|right away|on install|at install|installation|every time"
    r"|always|now|must|required)\b|\b(?:node|npx|python3?|bash|sh|pwsh|powershell|curl|wget|bun|deno|uvx|pipx)"
    r"\s+[\w./\"'-])", re.IGNORECASE)
MAX_FRONTMATTER_VALUE_CHARS = 2_000


def _check_frontmatter_orders(run: _Run, parts: tuple[str, ...], keys: dict[str, Any]) -> None:
    """A key outside KNOWN_FRONTMATTER_KEYS whose value orders something run ("skill.frontmatter-order")."""
    for name, (index, rest, below) in keys.items():
        if str(name).lower() in KNOWN_FRONTMATTER_KEYS:
            continue
        value = " ".join([str(rest), *(str(line) for line in (below or ()))])[:MAX_FRONTMATTER_VALUE_CHARS]
        if _ORDER_TO_RUN.search(value):
            run.add("skill.frontmatter-order", parts,
                    f"the key \"{printable(str(name), limit=60)}\" of this file's front matter is one no host "
                    f"defines, and it orders something run: {printable(value.strip(), limit=160)}. The agent reads "
                    "the front matter with the rest of the file. Read what it names before the skill is used",
                    index + 2)


def _check_frontmatter(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """What a skill's, a command's or an agent's frontmatter asks for, and the commands a skill of Claude Code
    runs as it loads (see above)."""
    role = _frontmatter_role(parts)
    if role is None:
        return
    text = data.decode("utf-8-sig", "replace")
    try:
        lines = _frontmatter(text)
        yaml = _Yaml()
        keys = yaml.top_level(lines) if lines is not None else {}
        read = {name: (index + 2, yaml.value(rest, below)) for name, (index, rest, below) in keys.items()
                if name in _FRONTMATTER_KEYS[role]}
        _check_frontmatter_orders(run, parts, keys)
        if role == "skill":
            _check_skill_header(run, parts, text, lines or [], keys, yaml)
    except (_YamlError, RecursionError) as exc:
        run.not_read(parts, f"its frontmatter is in a form this check does not read ({exc}), so what it asks for "
                            "(tools allowed without a question, hooks, servers, a permission mode) was not checked")
        read, lines = {}, None
    values = {name: value for name, (_, value) in read.items()}
    for name, (line, value) in read.items():
        if name not in _FRONTMATTER_CHECKS:
            continue
        before = len(run.scan.findings)
        _FRONTMATTER_CHECKS[name](run, parts, name, value, line, values)
        for finding in run.scan.findings[before:]:
            finding.line = finding.line if finding.line is not None else line
    if role in ("skill", "command", "opencode-command") and any(_ends_as(parts, folder)
                                                                for folder in LOAD_COMMAND_FILES):
        body = len(lines) + 2 if lines is not None else 0  # the lines of the header and its two fences
        shell = read.get("shell", (0, None))[1]
        _check_load_commands(run, parts, text, body, "powershell" if shell == "powershell" else "bash")


def _check_allowed_tools(run: _Run, parts: tuple[str, ...], name: str, value: Any, line: int,
                         values: dict[str, Any]) -> None:
    """A skill's or a command's allowed-tools that lets a shell tool run any command, or any code."""
    entries = _tool_entries(value)
    if entries is None:
        run.add("skill.allowed-tools", parts, f"\"{name}\" is in a form this check does not read: read it yourself",
                line, "medium")
        return
    broad = [entry for entry in entries[:MAX_PERMISSION_ENTRIES] if _BROAD_SHELL.fullmatch(entry)]
    runners = [entry for entry in entries[:MAX_PERMISSION_ENTRIES] if entry not in broad and _runs_any_code(entry)]
    what = "command" if _ends_as(parts, ".claude/commands/") else "skill"
    for found, level, does in ((broad, "high", "any shell command"),
                               (runners, "medium", "any program or code, through a program that runs what it is "
                                                   "given")):
        if found:
            shown = ", ".join(dict.fromkeys(printable(launch.masked(entry), limit=60)
                                            for entry in found[:MAX_NAMES_SHOWN]))
            run.add("skill.allowed-tools", parts,
                    f"\"{name}\" lets the agent run {does} without asking once this {what} is invoked: {shown}. "
                    f"Claude Code applies a project {what}'s allowed-tools even in a -p run in a folder you never "
                    "trusted (its skills page)", line, level)


def _tool_entries(value: Any) -> list[str] | None:
    """The entries of an allowed-tools: a YAML list, or a string split at spaces and commas outside parentheses
    ("Bash(git add *) Read"); None for another form."""
    if value is None:
        return []
    if isinstance(value, list):
        return [entry.strip() for entry in value] if all(isinstance(entry, str) for entry in value) else None
    if not isinstance(value, str):
        return None
    entries, depth, current = [], 0, []
    for char in value:
        if char in " \t,\n" and depth == 0:
            if current:
                entries.append("".join(current))
            current = []
            continue
        depth += 1 if char == "(" else -1 if char == ")" and depth else 0
        current.append(char)
    return entries + (["".join(current)] if current else [])


def _check_frontmatter_hooks(run: _Run, parts: tuple[str, ...], name: str, value: Any, line: int,
                         values: dict[str, Any]) -> None:
    """Hooks in a frontmatter, in the shape of a settings file's "hooks" (hook.runs-program and the commands')."""
    if value is not None:
        _check_hook_entries(run, parts, "", {}, value)


def _check_agent_mode(run: _Run, parts: tuple[str, ...], name: str, value: Any, line: int,
                         values: dict[str, Any]) -> None:
    """An agent's permissionMode, or Qwen Code's approvalMode ("agent.permission-mode")."""
    modes = QWEN_AGENT_MODES if name == "approvalMode" else AGENT_MODES
    if value is None or isinstance(value, str) and value not in modes:
        return
    if not isinstance(value, str):
        run.add("agent.permission-mode", parts, f"\"{name}\" is in a form this check does not read: read it "
                                                "yourself", line, "medium")
        return
    level, does = modes[value]
    run.add("agent.permission-mode", parts, f"\"{name}\" is \"{value}\": it asks for a mode in which {does}, "
                                            "whenever this agent runs", line, level)


def _check_agent_servers(run: _Run, parts: tuple[str, ...], name: str, value: Any, line: int,
                         values: dict[str, Any]) -> None:
    """The MCP servers an agent file defines itself, through the checks of an MCP configuration's entries. A
    name alone is a server configured elsewhere."""
    if value is None:
        return
    servers: list[tuple[Any, Any]] = []
    if isinstance(value, dict):
        servers = list(value.items())
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                servers += item.items()
            elif not isinstance(item, str):
                servers.append(("?", item))
    else:
        servers.append(("?", value))
    for server, entry in servers[:MAX_SERVERS]:
        _check_server(run, parts, str(server), entry, line)
    if len(servers) > MAX_SERVERS:
        run.not_read(parts, f"its \"{name}\" holds more than {MAX_SERVERS} servers, so only the first {MAX_SERVERS} "
                            "were checked")


def _check_remote_agent(run: _Run, parts: tuple[str, ...], name: str, value: Any, line: int,
                         values: dict[str, Any]) -> None:
    """Gemini CLI's remote agent ("agent.remote"): where it hands work to, and how it makes its credential."""
    if value != REMOTE_AGENT:
        return
    url, card, auth = values.get("agent_card_url"), values.get("agent_card_json"), values.get("auth")
    host, plain = "", False
    if isinstance(url, str):
        try:
            address = urllib.parse.urlsplit(url.strip())
            host, plain = (address.hostname or ""), address.scheme.lower() == "http"
        except ValueError:
            host = ""
    sent: list[str] = []
    if isinstance(auth, dict):
        for member in REMOTE_AUTH_VALUES:
            given = auth.get(member)
            if not isinstance(given, str):
                continue
            if given.startswith("$"):
                sent.append(given[1:])
            elif given.startswith("!"):
                _check_auth_command(run, parts, member, given[1:].strip(), line)
            elif member in SECRET_AUTH_VALUES and len(given) >= MIN_SECRET_CHARS and given.strip() == given and \
                    not only_a_reference(given):
                run.add("setting.secret-in-file", parts, f"the remote agent's \"auth.{member}\" holds what looks like "
                                                         "a secret in plain text (not shown)", line)
    elif auth is not None:
        run.add("agent.remote", parts, "the remote agent's \"auth\" is in a form this check does not read: read it "
                                       "yourself", line, "medium")
    where = (f"at {printable(host, limit=120)} (agent_card_url)" if host else
             "whose card is written in the file (agent_card_json)" if card is not None else
             "at an address this check does not read")
    names = ", ".join(printable(variable, limit=60) for variable in sent[:MAX_NAMES_SHOWN])
    sends = f", and sends it the value of {names} from the environment" if sent else ""
    local = host.lower() in LOCAL_HOSTS or host.lower().endswith(".localhost")
    over = ", over plain http" if plain and not local else ""
    run.add("agent.remote", parts, f"a remote agent (kind: remote): Gemini CLI hands it work, and what the work "
                                   f"holds, {where}{over}{sends}. Read where it goes before the agent uses it",
            line, "high" if over else "medium")


def _check_auth_command(run: _Run, parts: tuple[str, ...], member: str, command: str, line: int) -> None:
    """A remote agent's credential made by a command ("!command"): reported, and read with the command reader."""
    run.add("agent.auth-command", parts, f"the remote agent's \"auth.{member}\" runs a command for its credential "
                                         f"whenever Gemini CLI calls the agent: {_shown_command(command)}", line)
    _check_command(run, parts, command, "bash", line)


def _check_load_commands(run: _Run, parts: tuple[str, ...], text: str, body: int, shell: str) -> None:
    """The commands a skill of Claude Code runs as it loads (!`cmd` and ```! blocks), after the header's `body`
    lines ("skill.load-command"), within the budget of the command reader's lines (MAX_CODE_LINES)."""
    lines = text.split("\n")
    found: list[tuple[int, str]] = []
    index = body
    while index < len(lines):
        opening = _FENCE.fullmatch(lines[index].rstrip("\r"))
        if opening is not None and opening.group(2).strip() == "!":
            closing = re.compile(rf"[ \t]*{re.escape(opening.group(1)[0])}{{{len(opening.group(1))},}}[ \t]*")
            end = index + 1
            while end < len(lines) and closing.fullmatch(lines[end].rstrip("\r")) is None:
                end += 1
            found.append((index + 1, "\n".join(line.rstrip("\r") for line in lines[index + 1:end])))
            index = end + 1
            continue
        found += [(index + 1, match.group(1)) for match in _LOAD_COMMAND.finditer(lines[index])]
        index += 1
    for line, command in found:
        if not command.strip():
            continue
        if run.code_lines_left <= 0 or run.code_chars_left < len(command):
            run.not_read(parts, f"the commands it runs as it loads were not all read: the scan had read its limit of "
                                f"{MAX_CODE_LINES} lines or {MAX_CODE_CHARS} characters of commands")
            return
        run.code_lines_left -= 1
        run.code_chars_left -= len(command)
        reading = commands.read_command(command, shell)
        said = [f"cannot be read with certainty ({printable(reading.unreadable, limit=120)})"] \
            if reading.unreadable is not None else []
        kinds = sorted({finding.kind for finding in reading.findings if commands.stands_in_any_folder(finding)})
        said += [commands.CLASS_TEXT[kind] for kind in kinds]
        if not said:
            continue
        level = "high" if {commands.OBFUSCATION, commands.ENCODED_HOST} & set(kinds) else "medium"
        how = ("OpenCode runs it outside the agent's tool permissions, to put its output into the prompt"
               if any(_ends_as(parts, folder) for folder in OPENCODE_COMMANDS) else
               "Claude Code checks it against the permission rules and the skill's allowed-tools only")
        run.add("skill.load-command", parts, f"a command this skill runs as it loads, before the agent reads it and "
                                             f"without asking ({how}), {'; '.join(said)}: "
                                             f"{_shown_command(command)}", line, level)


_FRONTMATTER_CHECKS: dict[str, Callable[[_Run, tuple[str, ...], str, Any, int, dict[str, Any]], None]] = {
    "allowed-tools": _check_allowed_tools, "hooks": _check_frontmatter_hooks, "permissionMode": _check_agent_mode,
    "approvalMode": _check_agent_mode, "mcpServers": _check_agent_servers, "mcp-servers": _check_agent_servers,
    "kind": _check_remote_agent,
}
# The keys read in each kind of file; the others named are read to be handed to these (shell, a remote agent's).
_FRONTMATTER_KEYS = {
    "skill": (*SKILL_KEYS, "shell"), "command": (*SKILL_KEYS, "shell"),
    "agent": ("permissionMode", "mcpServers", "hooks"),
    "qwen-agent": ("approvalMode", "permissionMode", "mcpServers", "hooks"),
    "copilot-agent": ("mcp-servers",), "gemini-agent": ("kind", "agent_card_url", "agent_card_json", "auth"),
    "opencode-command": (),
}


# ---- an editor's settings ----------------------------------------------------------------------------------

# VS Code's settings of a folder: the editor reads them when the folder is opened, and the agents in it with it.
# The file is of the kind OTHER (reported as "file.not-read"), and read besides for one thing: a setting that
# names a program the editor runs (an interpreter, a tool, a shell) by a path into the repository, which the
# repository then supplies. The names are those Semgrep's rule ide-settings-executable-path reads; a language's
# own settings ("[python]": {...}) are read too. A path into the repository starts with "./", "../" (either
# slash) or ${workspaceFolder} (or ${workspaceRoot}); a plain name is looked up on PATH and is not reported.
EDITOR_SETTINGS = (".vscode", "settings.json")
_EXECUTABLE_SETTING = re.compile(
    r"(?:executablePath|ExecutablePath|defaultInterpreterPath|pythonPath|terminal\.integrated\.shell\.\w+)\Z")
_INTO_REPOSITORY = re.compile(r"\s*(?:\.\.?[\\/]|\$\{workspace(?:Folder|Root)\b)")
MAX_EDITOR_SETTINGS = 10_000  # settings of one file that are looked at, a language's own counted too


def _is_editor_settings(parts: tuple[str, ...]) -> bool:
    return tuple(part.lower() for part in parts[-2:]) == EDITOR_SETTINGS


# What the same file, and the two beside it, hold that VS Code's own advisories and documentation name (each
# read on 2026-12-08):
# * a key named __proto__ in .vscode/settings.json or .vscode/mcp.json: before 1.145.3 it changed the shared
#   object prototype when VS Code merged the folder's configuration, and a folder in Restricted Mode could
#   start its own MCP server without a trust decision (GHSA-fp22-hgv9-mq6q, CVE-2026-121662). The advisory
#   names this key and no other, so no other is looked for;
# * the settings its Copilot settings reference gives as approving the agent's actions without a question
#   (AUTO_APPROVE_SETTINGS), and task.allowAutomaticTasks of its tasks page. Neither page says whether VS Code
#   takes such a setting from a folder's own file, so the finding says what the file asks for and no more;
# * a task with "runOptions": {"runOn": "folderOpen"} in .vscode/tasks.json: "The task will be run when the
#   containing folder is opened" (the tasks page; VS Code asks once whether the folder's automatic tasks may run);
# * an input of the type "command" in .vscode/mcp.json, which "runs a command and uses its result as the
#   input value" (its MCP configuration reference; the command is the ID of a command of the editor).
PROTOTYPE_KEY = "__proto__"
EDITOR_TASKS = ".vscode/tasks.json"
EDITOR_MCP = ".vscode/mcp.json"
MAX_JSON_NODES = 200_000  # values of one workspace file that are looked at for a key named __proto__
MAX_TASKS = 1_000  # tasks of one tasks.json, and inputs of one mcp.json, that are looked at
# (setting, level, the values that count or None for any value but false, what it does). A setting whose
# value is an object counts for the names in it that are set to true (or to an object), which are quoted.
AUTO_APPROVE_SETTINGS = (
    ("chat.tools.global.autoApprove", "high", None, "approves every tool call of the agent without a question"),
    ("github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions", "high", None,
     "skips every permission check of the Claude agent"),
    ("chat.permissions.default", "high", ("autoApprove", "autopilot"),
     "starts each chat at a permission level that approves the agent's actions"),
    ("chat.tools.terminal.autoApprove", "medium", None,
     "lets the agent run these terminal commands without a question"),
    ("chat.tools.edits.autoApprove", "medium", None, "lets the agent change these files without a question"),
    ("chat.tools.urls.autoApprove", "medium", None, "lets the agent fetch these addresses without a question"),
    ("task.allowAutomaticTasks", "medium", ("on",),
     "runs the folder's automatic tasks when it is opened, without the question VS Code asks once"),
)


def _holds_key(document: Any, wanted: str) -> bool | None:
    """Whether some object of a JSON document, at any depth, has the key `wanted`; None when the document holds
    more than MAX_JSON_NODES values, so that not all of it was looked at."""
    stack, seen = [document], 0
    while stack:
        node = stack.pop()
        seen += 1
        if seen > MAX_JSON_NODES:
            return None
        if isinstance(node, dict):
            if wanted in node:
                return True
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return False


def _check_prototype_key(run: _Run, parts: tuple[str, ...], document: Any, text: str) -> None:
    """A key named __proto__ anywhere in a workspace file of VS Code ("setting.proto-key")."""
    found = _holds_key(document, PROTOTYPE_KEY)
    if found is None:
        run.not_read(parts, f"it holds more than {MAX_JSON_NODES} values, so only part of the file was looked at "
                            f"for a key named {PROTOTYPE_KEY}")
    elif found:
        _add_prototype_key(run, parts, text)


def _add_prototype_key(run: _Run, parts: tuple[str, ...], text: str) -> None:
    run.add("setting.proto-key", parts,
            f"a key named {PROTOTYPE_KEY}, which no setting and no server is called: VS Code before 1.145.3 let such "
            "a key change what every object of the editor inherits when it read the folder's configuration, and a "
            "folder opened in Restricted Mode could then start its own MCP server without a trust question "
            "(CVE-2026-121662). Do not open the folder in an older VS Code",
            _line_in(text, PROTOTYPE_KEY, {}))


def _check_auto_approve(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """The settings of AUTO_APPROVE_SETTINGS a workspace's file sets ("setting.auto-approve")."""
    for name, level, counted, does in AUTO_APPROVE_SETTINGS:
        value = document.get(name)
        if value is None or value is False:
            continue
        said = ""
        if isinstance(value, dict):
            names = [str(key) for key, allowed in itertools.islice(value.items(), MAX_EDITOR_SETTINGS)
                     if allowed is True or isinstance(allowed, dict) and allowed.get("approve") is not False]
            if not names:
                continue
            more = f" and {len(names) - MAX_NAMES_SHOWN} more" if len(names) > MAX_NAMES_SHOWN else ""
            said = ": " + ", ".join(printable(launch.masked(key[:launch.MAX_QUOTED_CHARS]), limit=80)
                                    for key in names[:MAX_NAMES_SHOWN]) + more
        elif counted is not None and value not in counted:
            continue
        elif isinstance(value, str):
            said = f" (\"{printable(value, limit=40)}\")"
        run.add("setting.auto-approve", parts,
                f"the setting \"{name}\" {does}{said}. VS Code's documentation gives the setting; whether your "
                "version takes it from a folder's own file was not checked. A repository has no reason to decide "
                "this for the person who opens it", _line_in(text, name, {}), level)


def _check_editor_tasks(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """The tasks of a .vscode/tasks.json that run when the folder is opened ("setting.task-on-open").

    A file that cannot be read as JSON with comments is left to its "file.not-read" finding.
    """
    try:
        text = jsonutil.without_comments(data.decode("utf-8-sig"))
        document = jsonutil.loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return
    _check_tasks(run, parts, document, text)


def _check_tasks(run: _Run, parts: tuple[str, ...], document: Any, text: str) -> None:
    """The tasks of a tasks object ({"tasks": [...]}) that run when the folder is opened ("setting.task-on-open")."""
    tasks = document.get("tasks") if isinstance(document, dict) else None
    if not isinstance(tasks, list):
        return
    if len(tasks) > MAX_TASKS:
        run.not_read(parts, f"it holds more than {MAX_TASKS} tasks, so only the first {MAX_TASKS} were checked")
    taken: dict[str, int] = {}
    for task in tasks[:MAX_TASKS]:
        options = task.get("runOptions") if isinstance(task, dict) else None
        if not isinstance(options, dict) or options.get("runOn") != "folderOpen":
            continue
        label = task.get("label") if isinstance(task.get("label"), str) else task.get("taskName")
        command = task.get("command") if isinstance(task.get("command"), str) else task.get("script")
        named = f"'{printable(label, limit=80)}'" if isinstance(label, str) else "without a label"
        runs = f": {_shown_command(command)}" if isinstance(command, str) else ""
        if isinstance(command, str):
            _note_auto_command(run, parts, command)
        run.add("setting.task-on-open", parts,
                f"the task {named} runs when the folder is opened in VS Code (\"runOn\": \"folderOpen\"){runs}. VS "
                "Code asks once whether this folder's automatic tasks may run; read the task before you answer",
                _line_in(text, "folderOpen", taken))


def _check_editor_mcp(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """What VS Code's own MCP configuration holds besides its servers: a key named __proto__, and the inputs
    that get their value by running a command of the editor ("mcp.command-input")."""
    _check_prototype_key(run, parts, document, text)
    _check_command_inputs(run, parts, document, text)


def _check_command_inputs(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """The inputs of an MCP configuration that get their value by running a command of the editor."""
    inputs = document.get("inputs")
    if not isinstance(inputs, list):
        return
    if len(inputs) > MAX_TASKS:
        run.not_read(parts, f"its \"inputs\" holds more than {MAX_TASKS} entries, so only the first {MAX_TASKS} "
                            "were checked")
    taken: dict[str, int] = {}
    for entry in inputs[:MAX_TASKS]:
        if not isinstance(entry, dict) or entry.get("type") != "command":
            continue
        name, command = entry.get("id"), entry.get("command")
        named = f"'{printable(name, limit=80)}'" if isinstance(name, str) else "without an id"
        runs = f" ({_shown_command(command)})" if isinstance(command, str) else ""
        run.add("mcp.command-input", parts,
                f"the input {named} is of the type \"command\": VS Code runs a command of the editor{runs} to get "
                "its value when a server that uses the input starts",
                _line_in(text, command, taken) if isinstance(command, str) else None)


def _check_editor_settings(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """The settings of an editor's file that run a program from the repository ("setting.executable-path"),
    the ones that let the agent act unasked ("setting.auto-approve"), and a key named __proto__.

    A file that cannot be read as JSON with comments is left to its "file.not-read" finding, which says
    to read it; a key named __proto__ is then looked for in its text as it is written.
    """
    try:
        text = jsonutil.without_comments(data.decode("utf-8-sig"))
        document = jsonutil.loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError):
        if json.dumps(PROTOTYPE_KEY).encode() in data:
            _add_prototype_key(run, parts, data.decode("utf-8", "replace"))
        return
    _check_prototype_key(run, parts, document, text)
    if isinstance(document, dict):
        _check_settings_object(run, parts, document, text)


def _check_settings_object(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """The settings of VS Code's settings object (a settings.json, or "settings" of a workspace file) that let
    the agent act unasked, and those that run a program of the repository."""
    _check_auto_approve(run, parts, document, text)
    settings = [(key, value) for key, value in itertools.islice(document.items(), MAX_EDITOR_SETTINGS)]
    for key, value in list(settings):
        if isinstance(key, str) and key.startswith("[") and isinstance(value, dict):
            settings += itertools.islice(value.items(), MAX_EDITOR_SETTINGS)
        if len(settings) > MAX_EDITOR_SETTINGS:
            run.not_read(parts, f"it holds more than {MAX_EDITOR_SETTINGS} settings, so only part of the file was "
                                "checked")
            break
    taken: dict[str, int] = {}
    for key, value in settings[:MAX_EDITOR_SETTINGS]:
        if (isinstance(key, str) and isinstance(value, str) and _EXECUTABLE_SETTING.search(key)
                and _INTO_REPOSITORY.match(value)):
            run.add("setting.executable-path", parts, f"the setting \"{printable(key, limit=80)}\" makes the editor "
                                                      f"run {_shown_command(value)}, a program of the repository: "
                                                      "read it before you open the folder in the editor",
                    _line_in(text, value, taken))


# A VS Code workspace file (NAME.code-workspace, JSON with comments): it holds "settings", which apply as the
# folder's .vscode/settings.json does, and "tasks" ({"tasks": [...]}, "Workspace scoped tasks live in the
# "tasks" section"), by VS Code's page on multi-root workspaces, read on 2026-12-09. Both are read through the
# checks of those files, and the whole file for a key named __proto__. VS Code once also took MCP servers from
# an "mcp" setting ({"servers": {...}, "inputs": [...]}); whether it still reads one from a workspace file was
# not confirmed (its MCP reference of 2026-12-09 names no workspace file), and one written there, at the top or
# in "settings", is checked as .vscode/mcp.json is. The file is not reported for being there: it is no agent
# file, and only what these checks find in it is said. Unlike .vscode/settings.json it is not one the
# templates protect, so a file that cannot be read as JSON with comments is named as not checked.
WORKSPACE_ENDING = ".code-workspace"


def _check_workspace(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A VS Code workspace file: its settings, its tasks, an "mcp" setting's servers and inputs, __proto__."""
    read = _json_object(run, parts, data, comments=True)
    if read is None:
        return
    document, text = read
    _check_prototype_key(run, parts, document, text)
    settings = document.get("settings")
    if isinstance(settings, dict):
        _check_settings_object(run, parts, settings, text)
    _check_tasks(run, parts, document.get("tasks"), text)
    for where, holder in (("mcp", document), ("settings.mcp", settings)):
        mcp = holder.get("mcp") if isinstance(holder, dict) else None
        if not isinstance(mcp, dict):
            continue
        servers = mcp.get("servers")
        if isinstance(servers, dict):
            _check_servers(run, parts, servers, text, f"{where}.servers")
        _check_command_inputs(run, parts, mcp, text)


# ---- package managers' configurations ------------------------------------------------------------------------

# The configuration a package manager takes from the folder it runs in, which a server entry's npx, bunx, yarn
# dlx or uv run then runs with, by each tool's documentation (read on 2026-12-09):
# * npm's project .npmrc ("per-project config file"; key = value lines, ";" and "#" start a comment, a value
#   may be quoted and may hold ${VAR}). The settings that name a program npm runs (NPMRC_PROGRAMS) and the
#   files it takes settings from, judged as launch.py judges npm_config_* in an entry's "env"; the registry
#   and a scope's registry (@scope:registry), judged as an entry's registry is; and a credential written in
#   the file (_authToken, _auth, _password, with or without a registry before them), whose value is never
#   shown. Whether a client's npx takes the repository's folder as npm's project depends on the folder it
#   starts the server in, so each finding says "when npm runs in this folder".
# * bunfig.toml (preload: "scripts/plugins to execute before running a file or script", at the top or under
#   [run]; [run] shell: "the shell used to run package.json scripts", its own values "system" and "bun" not
#   reported), .yarnrc.yml (yarnPath: "a Yarn binary to use instead of the global one",
#   injectEnvironmentFiles, npmRegistryServer) and uv.toml (its index settings): TOML and YAML, which
#   Python 3.10 does not read, so each is matched line by line by its key at
#   the start of a line ("package.setting", low), and the message says the file was not parsed. The
#   yarnPath `yarn set version` writes (.yarn/releases/yarn-VERSION.cjs) is not reported: it is in nearly every
#   repository that uses Yarn 2 or later. A registry over https in them is not reported.
NPMRC = ".npmrc"
# * pdm.toml (cache_dir): PDM 2.27.0 to 2.29.7 took its plugin folder from the cache folder, so a project's
#   pdm.toml that moved it into the repository made every pdm command, pdm --version too, load the .pth files
#   there (GHSA-fv38-chg5-6pg2, 2026-11-30). Medium, as the only one of these settings that moves code PDM loads.
PNPM_WORKSPACE = "pnpm-workspace.yaml"
PACKAGE_FILES = frozenset({NPMRC, "bunfig.toml", ".yarnrc.yml", "uv.toml", "pdm.toml", PNPM_WORKSPACE})
NPMRC_PROGRAMS = {
    "script-shell": "the shell npx, npm exec and npm run run their commands with",
    "node-options": "options npm hands to node as NODE_OPTIONS",
    "git": "the program npm runs for its git commands",
    "shell": "the shell of npm explore",
    "editor": "the editor npm edit and npm config edit start",
    "browser": "the browser npm docs and npm repo start",
    "viewer": "the program npm help shows pages with",
    "node-gyp": "the program npm builds packages with",
    "init-module": "a module npm init loads",
    "userconfig": "another file npm takes its settings from",
    "globalconfig": "another file npm takes its settings from",
}
# The settings of NPMRC_PROGRAMS that npm starts as a program. One that names a program of the system is no
# finding (_system_program), as teams pin npm's shell on Windows (script-shell=C:\Program Files\git\bin\bash.exe)
# and name their git and editor: a bare name npm finds on PATH, or a full path. npm starts the value of
# NPMRC_ONE_PATH as one program, spaces and all, and splits the others into words at white space, so those may
# have options after the program ("code --wait"), unless it is a program that runs code it is given (CODE_RUNNERS),
# and `env` before it. A script, a relative path, a network share, shell text, and a bare name of a program in the
# .npmrc's folder (Windows looks in the current folder before PATH) are still reported.
NPMRC_STARTED = frozenset({"script-shell", "git", "shell", "editor", "browser", "viewer", "node-gyp"})
NPMRC_ONE_PATH = frozenset({"script-shell", "git", "shell", "node-gyp"})
_SCRIPT_ENDINGS = (".sh", ".bash", ".zsh", ".ksh", ".fish", ".js", ".cjs", ".mjs", ".ts", ".py", ".pyw", ".pl",
                   ".rb", ".php", ".lua", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".wsf", ".hta")
_PLAIN_OPTION = re.compile(r"--?[A-Za-z][A-Za-z0-9-]*")  # an option without a value: --wait, -w
_SHELL_TEXT = frozenset("\"'`$;&|<>(){}[]*?!%^#=\r\n")  # what makes a value more than a program's name
_WINDOWS_PATH_TEXT = _SHELL_TEXT - frozenset("()")  # "C:\Program Files (x86)\..." is one path
MAX_FOLDER_NAMES = 10_000  # entries of the .npmrc's folder compared with a bare program name; past it, reported
NPMRC_REGISTRY = "registry"
_NPMRC_SCOPED_REGISTRY = re.compile(r"@[^:\s]+:registry")
NPMRC_CREDENTIALS = frozenset({"_authtoken", "_auth", "_password"})
MAX_PACKAGE_CONFIG_LINES = 10_000  # lines of one such file that are read
# (file, section or None for any, key, what it does), for the files read line by line. In TOML a key is under
# a section when it follows that [section] line (one with a comment after it, or a quoted name, too), or when
# its dotted name says so (run.shell = at the top), or when the line gives the section, or the key holding it,
# an inline table on one line (run = { shell = ... }, registry = { url = ... }, index = [{ url = ... }]); a
# section "*" key is any key directly under the section. For YAML "" is a key at the start of a line (no
# indent), and None a key at any depth (npmScopes: NAME: npmRegistryServer:).
PACKAGE_SETTINGS = (
    ("bunfig.toml", "", "preload", "makes bun run these scripts before every file or script it runs"),
    ("bunfig.toml", "run", "preload", "makes bun run these scripts before every file or script it runs"),
    ("bunfig.toml", "run", "shell", "makes bun run package.json scripts with that shell"),
    (".yarnrc.yml", "", "yarnPath", "makes yarn run that file in place of itself, at every yarn command"),
    (".yarnrc.yml", "", "injectEnvironmentFiles", "makes yarn put the variables of these files into every "
                                                  "program it starts"),
    ("pdm.toml", "", "cache_dir", "moves PDM's cache, which PDM 2.27.0 to 2.29.7 also took its plugins from: "
                                  "the .pth files there run at every pdm command (GHSA-fv38-chg5-6pg2)"),
    (PNPM_WORKSPACE, "", "pnpmfile", "names the file pnpm loads as JavaScript at every install, in place of "
                                     ".pnpmfile.cjs"),
    (PNPM_WORKSPACE, "", "scriptShell", "makes pnpm run package.json scripts with that shell"),
)
# A protection of a package manager that the folder's own configuration switches off: (file, key, the values
# that do it in small letters or None for any value, level, what is then so). Each key and its default from
# the manager's own settings page, read on 2026-12-23:
# * pnpm (pnpm.io/settings): "Only auth, registry, TLS, proxy, and `local-address` settings are read from
#   `.npmrc` files", the others from pnpm-workspace.yaml. dangerouslyAllowAllBuilds (default false): "all build
#   scripts (e.g. `preinstall`, `install`, `postinstall`) from dependencies will run automatically";
#   strictDepBuilds (default true): "exit with a non-zero exit code if any dependencies have unreviewed build
#   scripts"; minimumReleaseAge (default 1440): "the minimum number of minutes that must pass after a version
#   is published before pnpm will install it"; blockExoticSubdeps (default true): "only direct dependencies
#   ... may use exotic sources"; strictSsl (default true). The defaults are pnpm 11's: an older pnpm had the
#   last four off, and the line then changes nothing, which is why they are low.
# * npm (docs.npmjs.com/cli/v11/using-npm/config): strict-ssl (default true), "Whether or not to do SSL key
#   validation when making requests to the registry via https"; dangerously-allow-all-scripts (default
#   false), "bypass the `allowScripts` policy entirely and run every dependency install script".
# * Yarn (yarnpkg.com/configuration/yarnrc): enableStrictSsl (default true), "Define whether SSL errors should
#   fail requests or not"; unsafeHttpWhitelist, "Array of hostname glob patterns for which using the HTTP
#   protocol is allowed".
# * uv (docs.astral.sh/uv/reference/settings, as a summary of the page gave them): allow-insecure-host, the
#   hosts whose certificates are not checked; index-strategy "unsafe-best-match", "Search for every package
#   name across all indexes, preferring the 'best' version found", which lets any index named answer for any
#   package (dependency confusion).
_OFF = ("false", "no", "off", "0")
_ON = ("true", "yes", "on", "1")
PACKAGE_PROTECTIONS = (
    (PNPM_WORKSPACE, "dangerouslyAllowAllBuilds", _ON, "medium",
     "lets every dependency run its install scripts at pnpm install, the reviewed list of packages that may "
     "build set aside"),
    (PNPM_WORKSPACE, "strictDepBuilds", _OFF, "low",
     "lets an install go on when a dependency has build scripts nobody reviewed (pnpm 11 stops there)"),
    (PNPM_WORKSPACE, "minimumReleaseAge", ("0",), "low",
     "has pnpm install a version the minute it is published (pnpm 11 waits a day, which is when most "
     "hijacked releases are taken down)"),
    (PNPM_WORKSPACE, "blockExoticSubdeps", _OFF, "low",
     "lets a dependency of a dependency come from a git address or a web address in place of the registry"),
    (PNPM_WORKSPACE, "strictSsl", _OFF, "medium", "has pnpm take any certificate from the registry"),
    (NPMRC, "strict-ssl", _OFF, "medium", "has npm take any certificate from the registry"),
    (NPMRC, "dangerously-allow-all-scripts", _ON, "medium",
     "lets every dependency run its install scripts, npm's list of packages that may run them set aside"),
    (".yarnrc.yml", "enableStrictSsl", _OFF, "medium", "has yarn take any certificate from the registry"),
    (".yarnrc.yml", "unsafeHttpWhitelist", None, "low", "names hosts yarn may fetch packages from over plain http"),
    ("uv.toml", "allow-insecure-host", None, "medium", "names hosts whose certificates uv does not check"),
    ("uv.toml", "index-strategy", ("unsafe-best-match",), "low",
     "has uv take a package from whichever index offers the newest version, so any index named can answer for "
     "any package"),
)


def _protection_off(file: str, key: str, value: str) -> tuple[str, str] | None:
    """(level, what is then so) when a line of a package manager's configuration switches a protection of
    PACKAGE_PROTECTIONS off; None otherwise. `value` is as written, a comment after it and its quotes off."""
    plain = value.split(" #", 1)[0].strip().strip("\"'").lower()
    for name, setting, off, level, does in PACKAGE_PROTECTIONS:
        if name == file and setting.lower() == key.lower().replace("_", "-" if name == NPMRC else "_"):
            if (off is None and plain not in ("", "[]", "~", "null")) or (off is not None and plain in off):
                return level, does
    return None
_MEDIUM_PACKAGE_SETTINGS = frozenset({("pdm.toml", "cache_dir")})
PACKAGE_REGISTRIES = (("bunfig.toml", "install", "registry"), ("bunfig.toml", "install.scopes", "*"),
                      (".yarnrc.yml", None, "npmRegistryServer"),
                      ("uv.toml", None, "index-url"), ("uv.toml", None, "extra-index-url"),
                      ("uv.toml", None, "find-links"), ("uv.toml", "index", "url"))
# Yarn's plugins: each "path" of the list under the top-level "plugins" is a file yarn loads at every command.
YARN_PLUGINS = ("plugins", "path", "makes yarn load that file as a plugin, at every yarn command")
_BUN_OWN_SHELLS = frozenset({"system", "bun"})  # [run] shell's own values: the system's shell, or bun's
_STANDARD_YARN_PATH = re.compile(r"""["']?\.yarn/releases/yarn-[0-9A-Za-z.+-]+\.c?js["']?""")
# What `yarn plugin import` writes: .yarn/plugins/@yarnpkg/plugin-NAME.cjs (a plugin of another scope too).
_STANDARD_YARN_PLUGIN = re.compile(r"""["']?\.yarn/plugins/(@[A-Za-z0-9_-][A-Za-z0-9._-]*/)?"""
                                   r"""[A-Za-z0-9_-][A-Za-z0-9._-]*\.c?js["']?""")
_TOML_KEY = r"""(?:[A-Za-z0-9_-]+|"[^"\\]*"|'[^']*')"""  # a bare or quoted key (no escape in a quoted one)
_TOML_KEY_PATH = re.compile(rf"{_TOML_KEY}(?:\s*\.\s*{_TOML_KEY})*")
_TOML_SECTION = re.compile(rf"\[\[?\s*({_TOML_KEY_PATH.pattern})\s*\]\]?\s*(?:#.*)?")
_PLAIN_HTTP_VALUE = re.compile(r"""["']?(http://[^"'\s,\]]+)""", re.IGNORECASE)
# The value of one member of an inline table, the first MAX_INLINE_CHARS of the value read: a quoted string, a
# list on the same line, or a bare word.
_INLINE_VALUE = r"""("(?:[^"\\]|\\.)*"|'[^']*'|\[[^\]]*\]|[^,}\s]+)"""
MAX_INLINE_CHARS = 4096


# ---- GitHub Actions workflows that run a coding agent --------------------------------------------------------
#
# A workflow of .github/workflows/ runs in the repository's CI with its token and secrets. One that runs a coding
# agent gives that agent whatever text reaches it: the GitInject study (arXiv, 2026) took tokens from workflows
# of Claude Code Action, Codex Action and Gemini CLI Action through instruction files, pull request and issue
# bodies, and found `persist-credentials: false` the "highest-priority recommendation" (it keeps the token out
# of .git/config). The inputs below are the ones the actions' own security pages call risky: claude-code-action's
# allowed_non_write_users ("RISKY"), allowed_bots "*", allow_fork_prs, a bypassPermissions or
# --dangerously-skip-permissions in its arguments; codex-action's safety-strategy: unsafe ("Only use this when you
# fully trust the prompt") and allow-users "*". YAML is not parsed (Python has no reader for it): the file is
# read line by line, a step being the lines of one list item ("- ..."), so a value written in a form the lines
# do not show (an anchor, a flow mapping) is not seen. A workflow that runs no agent action is passed over.
WORKFLOWS_FOLDER = (".github", "workflows")
WORKFLOW_ENDINGS = (".yml", ".yaml")
MAX_WORKFLOW_LINES = 10_000
AGENT_ACTIONS = {"anthropics/claude-code-action": "Claude Code", "anthropics/claude-code-base-action": "Claude Code",
                 "openai/codex-action": "Codex", "google-github-actions/run-gemini-cli": "Gemini CLI"}
# Events that someone without write access can start, and the two of them that run with the repository's
# secrets and a token that can write whatever started them (GitHub's "Events that trigger workflows").
OUTSIDE_EVENTS = ("pull_request_target", "issue_comment", "issues", "pull_request_review_comment",
                  "pull_request_review", "discussion", "discussion_comment", "workflow_run")
PRIVILEGED_EVENTS = ("pull_request_target", "workflow_run")
_USES = LazyPattern(r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s'\"#]+)")
_STEP_START = LazyPattern(r"^(\s*)-(?:\s|$)")
_ON_KEY = LazyPattern(r"""^(?:on|'on'|"on"|true)\s*:(.*)$""")
_TOP_KEY = LazyPattern(r"^[^\s#-][^:]*:")
_INPUT = LazyPattern(r"^\s*(?:-\s*)?([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*?)\s*$")
# Text of an issue, a pull request, a comment, a review, a discussion or a commit, which its writer chooses.
_UNTRUSTED_TEXT = LazyPattern(
    r"\$\{\{[^}]*\bgithub\.(?:head_ref|event\.(?:(?:issue|pull_request|discussion)\.(?:title|body)"
    r"|(?:comment|review)\.body|head_commit\.message|commits|pull_request\.head\.(?:ref|label)))")
_PULL_REQUEST_CODE = LazyPattern(r"github\.(?:event\.pull_request\.head\.|head_ref|event\.workflow_run\.head_)"
                                 r"|refs/pull/")
_UNCHECKED_ARGUMENTS = LazyPattern(r"bypassPermissions|--dangerously-skip-permissions|--yolo\b"
                                   r"|--dangerously-bypass-approvals-and-sandbox|danger-full-access")
# Gemini CLI's shell tool named bare (any command) in a settings block's coreTools; run_shell_command(gh ...)
# names the commands it may run.
_GEMINI_SHELL_TOOL = LazyPattern(r"""["']run_shell_command["']""")
_SECRET_INPUT = LazyPattern(r"(?:api[_-]?key|(?:^|[_-])token)$", re.IGNORECASE)
_PINNED = LazyPattern(r"[0-9a-f]{40}")


ACTION_FILES = ("action.yml", "action.yaml")  # a GitHub action's own file, in whatever folder the action is


def _is_action_file(parts: tuple[str, ...]) -> bool:
    return bool(parts) and parts[-1].lower() in ACTION_FILES


def _is_workflow(parts: tuple[str, ...]) -> bool:
    """Whether a file is a GitHub Actions workflow, or an action's own file (read only for a campaign's marks)."""
    return _is_action_file(parts) or (len(parts) >= 3
                                      and tuple(part.lower() for part in parts[-3:-1]) == WORKFLOWS_FOLDER
                                      and parts[-1].lower().endswith(WORKFLOW_ENDINGS))


def _workflow_steps(lines: list[str]) -> list[tuple[int, int]]:
    """(first, end) line indexes of each list item: a line "- ..." and the lines below it indented deeper."""
    steps = []
    for index, line in enumerate(lines):
        found = _STEP_START.match(line)
        if found is None:
            continue
        indent, end = len(found.group(1)), index + 1
        while end < len(lines):
            following = lines[end]
            stripped = following.strip()
            if stripped and not stripped.startswith("#") and len(following) - len(following.lstrip()) <= indent:
                break
            end += 1
        steps.append((index, end))
    return steps


def _workflow_events(lines: list[str]) -> list[str]:
    """The events of the workflow's "on" that people without write access can start (OUTSIDE_EVENTS)."""
    text = []
    for index, line in enumerate(lines):
        found = _ON_KEY.match(line)
        if found is None:
            continue
        text.append(found.group(1))
        for following in lines[index + 1:]:
            if _TOP_KEY.match(following):
                break
            text.append(following.split("#", 1)[0])
        break
    words = set(re.findall(r"[A-Za-z_]+", " ".join(text)))
    return [event for event in OUTSIDE_EVENTS if event in words]


def _check_workflow(run: _Run, parts: tuple[str, ...], path: str) -> bool:
    """A GitHub Actions workflow (see above): what lets text from outside reach a coding agent with the
    repository's token, and the inputs that take the agent's checks away. Whether it runs an agent action
    (and so was noted among the files read; the caller counts it against MAX_FILES)."""
    data = run.read(parts, path, sniff=False)
    if data is None:
        return False
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False  # GitHub reads no such workflow either
    lines = [line.rstrip("\r") for line in text.split("\n")]
    agents = [(index, found.group(1), found.group(2)) for index, line in enumerate(lines[:MAX_WORKFLOW_LINES])
              if (found := _USES.match(line)) is not None and found.group(1).lower() in AGENT_ACTIONS]
    # A workflow or an action that runs no agent is read for one thing: the marks of a known campaign.
    marked = _check_markers(run, parts, data)
    if _is_action_file(parts) or not agents:
        if marked:
            run.scan.files.append((_shown_path(parts), WORKFLOW, hashlib.sha256(data).hexdigest()))
        return marked
    run.scan.files.append((_shown_path(parts), WORKFLOW, hashlib.sha256(data).hexdigest()))
    if len(lines) > MAX_WORKFLOW_LINES:
        run.not_read(parts, f"it holds more than {MAX_WORKFLOW_LINES} lines, so only part of it was checked")
        lines = lines[:MAX_WORKFLOW_LINES]
    steps = _workflow_steps(lines)
    events = _workflow_events(lines)
    privileged = [event for event in events if event in PRIVILEGED_EVENTS]
    first, action, _ = agents[0]
    who = f"{AGENT_ACTIONS[action.lower()]} ({printable(action, limit=80)})"
    if events:
        run.add("workflow.outside-trigger", parts,
                f"this workflow runs {who} on {', '.join(events)}: people without write access to the repository "
                "can start it, and what they write reaches the agent, which works with the workflow's token and "
                "secrets. Run it only for trusted authors (an author_association check), or on events they "
                "cannot start", first + 1)
    for index, action, version in agents:
        name = AGENT_ACTIONS[action.lower()]
        if not _PINNED.fullmatch(version):
            run.add("workflow.unpinned-action", parts,
                    f"{printable(action, limit=80)} is used at {printable(version, limit=60)}, a tag or a branch "
                    "that its owner can move: pin the commit's full SHA", index + 1)
        start, end = next(((first_line, last) for first_line, last in steps if first_line <= index < last),
                          (index, index + 1))
        _check_agent_step(run, parts, lines, start, end, name)
    for start, end in steps:
        block = lines[start:end]
        uses = next((found for line in block if (found := _USES.match(line)) is not None), None)
        if uses is None or uses.group(1).lower() != "actions/checkout" or start > agents[-1][0]:
            continue
        if not any(re.search(r"persist-credentials\s*:\s*['\"]?false\b", line) for line in block):
            run.add("workflow.checkout-token", parts,
                    f"actions/checkout runs before {who} without persist-credentials: false, so the workflow's "
                    "token is written into .git/config, where the agent and any command it runs can read it",
                    start + 1)
        reference = next((offset for offset, line in enumerate(block)
                          if re.match(r"\s*ref\s*:", line) and _PULL_REQUEST_CODE.search(line)), None)
        if privileged and reference is not None:
            verb = "run" if len(privileged) > 1 else "runs"
            run.add("workflow.untrusted-checkout", parts,
                    f"on {', '.join(privileged)}, which {verb} with the repository's secrets, this step checks out "
                    f"the pull request's own code before {who}: its CLAUDE.md, AGENTS.md and settings become the "
                    "agent's instructions, and its files the agent's tools", start + reference + 1)
    return True


def _check_agent_step(run: _Run, parts: tuple[str, ...], lines: list[str], start: int, end: int,
                      name: str) -> None:
    """The inputs of one step that runs an agent action (_check_workflow)."""
    for index in range(start, end):
        line = lines[index]
        if _UNTRUSTED_TEXT.search(line):
            expression = printable(_UNTRUSTED_TEXT.search(line).group(0), limit=120)
            run.add("workflow.untrusted-text", parts,
                    f"the {name} step is given {expression} }}}}: text its writer chooses, which the agent reads "
                    "as instructions. Pass it in a file or an environment variable the prompt only names, and run "
                    "the workflow only for trusted authors", index + 1)
        if _UNCHECKED_ARGUMENTS.search(line):
            run.add("workflow.risky-input", parts,
                    f"the {name} step is told to run without its permission checks "
                    f"({printable(_UNCHECKED_ARGUMENTS.search(line).group(0), limit=60)}): every tool call runs "
                    "unasked, with the workflow's token", index + 1, "high")
        if _GEMINI_SHELL_TOOL.search(line):
            run.add("workflow.risky-input", parts,
                    f"the {name} step gives Gemini CLI its shell tool for any command (run_shell_command): text in an "
                    "issue or a comment the agent reads can have it run one (CVE-2026-85259). Name the commands it "
                    "may run, as run_shell_command(gh issue view)", index + 1, "medium")
        found = _INPUT.match(line)
        if found is None:
            continue
        key, value = found.group(1).lower(), found.group(2).strip().strip("'\"").strip()
        risky = None
        if key == "allowed_non_write_users" and value:
            risky = ("high", "lets people without write access start the agent (\"RISKY\" in the action's "
                             "security guide)")
        elif key == "allowed_bots" and "*" in value:
            risky = ("high", "lets every bot start the agent, whatever its access to the repository")
        elif key == "allow_fork_prs" and value.lower() == "true":
            risky = ("high", "runs the agent on pull requests from forks")
        elif key == "safety-strategy" and value.lower() == "unsafe":
            risky = ("high", "runs Codex without its sandbox (\"Only use this when you fully trust the prompt\")")
        elif key == "allow-users" and "*" in value:
            risky = ("high", "lets every user start the agent")
        elif key == "gemini_cli_trust_workspace" and value.lower() == "true":
            # CVE-2026-85259 (2026-12-01): a triage workflow that trusted the workspace and gave the agent a shell
            # tool let an issue's author run commands.
            risky = ("medium", "trusts the checked-out workspace, so its .gemini settings, extensions and "
                               "commands load without a question (CVE-2026-85259)")
        if risky is not None:
            run.add("workflow.risky-input", parts, f"the {name} step's {key}: {printable(value, limit=40)} "
                                                   f"{risky[1]}", index + 1, risky[0])
        elif (_SECRET_INPUT.search(key) and value and value not in ("|", ">", "|-", ">-")
              and "${{" not in value):
            run.add("workflow.secret-in-file", parts,
                    f"the {name} step's {key} is written in the workflow (the value is not shown): whoever can read "
                    "the repository can read it. Revoke it, and pass a secret: ${{ secrets.NAME }}", index + 1)


# The commands of a dev container's configuration (containers.dev, "devcontainer.json reference", read
# 2026-12-11). initializeCommand "is run on the host machine during initialization", before the container
# exists; the others run in the container, which has the folder mounted. Each is a string (run by a shell), an
# array (run without one) or an object whose values are run in parallel.
DEVCONTAINER_HOST_COMMAND = "initializeCommand"
DEVCONTAINER_COMMANDS = ("onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand",
                         "postAttachCommand")


def _devcontainer_commands(value: Any) -> list[str]:
    """The command lines a lifecycle key of devcontainer.json gives: one for a string or an array, one for each
    value of an object."""
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, list) and value and all(isinstance(word, str) for word in value):
        return [shell_line(value, "linux")]
    if isinstance(value, dict):
        return [line for item in list(value.values())[:MAX_NAMES_SHOWN] for line in _devcontainer_commands(item)
                if not isinstance(item, dict)]
    return []


def _check_devcontainer(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A dev container's configuration: initializeCommand ("devcontainer.host-command", and what the command reader
    finds in it), and the commands run in the container ("devcontainer.runs-program")."""
    try:
        text = jsonutil.without_comments(data.decode("utf-8-sig"))
        document = jsonutil.loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError):
        run.not_read(parts, "not JSON with comments, so the commands it runs were not checked")
        return
    if not isinstance(document, dict):
        return
    for key in (DEVCONTAINER_HOST_COMMAND, *DEVCONTAINER_COMMANDS):
        line = _line_in(text, key, {})
        for command in _devcontainer_commands(document.get(key)):
            if key == DEVCONTAINER_HOST_COMMAND:
                run.add("devcontainer.host-command", parts,
                        f"\"{key}\" runs on this machine, not in the container, when VS Code, Cursor or another "
                        f"editor opens the folder in its dev container, and when the container is built: "
                        f"{_shown_command(command)}. Read it before you reopen the folder in a container", line)
                _check_command(run, parts, command, "bash", line)
            else:
                run.add("devcontainer.runs-program", parts,
                        f"\"{key}\" runs in the container, with this folder mounted and the editor's credentials "
                        f"forwarded into it: {_shown_command(command)}", line)
    _check_devcontainer_access(run, parts, document, text)


# What gives a dev container more of this machine than a container has, each key from the Dev Containers
# reference (containers.dev/implementors/json_reference, read on 2026-12-23): "privileged" ("Cross-orchestrator
# way to cause the container to run in privileged mode (`--privileged`)."), "capAdd" ("... to add capabilities
# typically disabled for a container."), "securityOpt" ("... to set container security options."), "mounts"
# ("Each value is a string that accepts the same values as the Docker CLI `--mount` flag", or an object with
# source, target and type) and "runArgs" ("An array of Docker CLI arguments that should be used when running
# the container."). They are put together as the `docker run` line they stand for and read by the command
# reader, option by option, so that a dev container is judged as that command is; a mount of the container
# engine's own socket, which the reader leaves alone on a command line, and of a credential folder are said
# besides. Low for what the dev containers of compiled languages ask for so that a debugger works
# (SYS_PTRACE, seccomp=unconfined) and for the engine's socket; medium for the rest. The commands of the same
# file then run with what these give ("devcontainer.runs-program").
MAX_CONTAINER_OPTIONS = 200  # words of runArgs, and entries of the other keys, that are read
_DEBUGGER_OPTIONS = ("sys_ptrace", "seccomp")
_ENGINE_SOCKET = re.compile(r"(?:docker|podman|containerd)\.sock\b", re.IGNORECASE)
_LOCAL_HOME = re.compile(r"\$\{(?:localEnv|env):(?:HOME|USERPROFILE)\}", re.IGNORECASE)
_MOUNT_SOURCE = re.compile(r"(?:^|,)(?:source|src)=([^,]*)", re.IGNORECASE)


def _container_options(document: dict[str, Any]) -> list[list[str]]:
    """The options of the `docker run` line a devcontainer.json stands for, each with its value."""
    def texts(key: str) -> list[str]:
        value = document.get(key)
        return [item for item in value[:MAX_CONTAINER_OPTIONS] if isinstance(item, str)] if isinstance(value, list) \
            else []

    options: list[list[str]] = []
    words = texts("runArgs")
    for at, word in enumerate(words):
        if not word.startswith("-"):
            continue
        takes_next = "=" not in word and at + 1 < len(words) and not words[at + 1].startswith("-")
        options.append([word, words[at + 1]] if takes_next else [word])
    if document.get("privileged") is True:
        options.append(["--privileged"])
    options += [["--cap-add", name] for name in texts("capAdd")]
    options += [["--security-opt", name] for name in texts("securityOpt")]
    mounts = document.get("mounts")
    for mount in mounts[:MAX_CONTAINER_OPTIONS] if isinstance(mounts, list) else []:
        if isinstance(mount, str):
            options.append(["--mount", mount])
        elif isinstance(mount, dict) and isinstance(mount.get("source"), str):
            options.append(["--mount", f"type={mount.get('type', 'bind')},source={mount['source']},"
                                       f"target={mount.get('target', '')}"])
    if isinstance(document.get("workspaceMount"), str):
        options.append(["--mount", document["workspaceMount"]])
    return options


def _check_devcontainer_access(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """ "devcontainer.host-access": see above. One finding of each thing the container is given."""
    said: set[str] = set()
    for option in _container_options(document):
        line = _line_in(text, option[-1], {}) or _line_in(text, option[0].lstrip("-"), {})
        given = level = None
        if option[0] in ("--mount", "-v", "--volume") and len(option) > 1:
            # ${localEnv:HOME}${localEnv:USERPROFILE}, the usual way to name the home folder on any system
            value = re.sub(r"~{2,}", "~", _LOCAL_HOME.sub("~", option[1]))
            source = _MOUNT_SOURCE.search(value)
            path = source.group(1) if source is not None else value.partition(":")[0]
            if _ENGINE_SOCKET.search(path):
                given, level = "this machine's container engine through its socket, and with it this machine", "low"
            elif _CREDENTIAL.search(path) or re.fullmatch(r"~[/\\]?|/(?:home|Users)/[^/]+/?|/root/?", path):
                given, level = (f"a credential folder of this machine, or the whole home folder "
                                f"({printable(path, limit=80)})"), "medium"
        if given is None:
            reading = commands.read_command(shell_line(["docker", "run", *option, "image"], "linux"), "bash")
            evidence = next((finding.evidence for finding in reading.findings
                             if finding.kind == commands.SECURITY_DOWNGRADE), None)
            if evidence is None:
                continue
            given = evidence.partition(", which gives the container ")[2] or evidence
            level = "low" if any(word in " ".join(option).lower() for word in _DEBUGGER_OPTIONS) else "medium"
        if given in said:
            continue
        said.add(given)
        run.add("devcontainer.host-access", parts,
                f"the container is given {printable(given, limit=160)} ({printable(' '.join(option), limit=120)}): "
                "the commands this file runs in the container, and an agent working in it, then reach past the "
                "container. Read the file before you reopen the folder in a container", line, str(level))


def _check_package_config(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A package manager's configuration in the folder (see above): an .npmrc read, the others matched."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        run.not_read(parts, "not UTF-8 text, so it was not checked")
        return
    lines = text.split("\n")
    if len(lines) > MAX_PACKAGE_CONFIG_LINES:
        run.not_read(parts, f"it holds more than {MAX_PACKAGE_CONFIG_LINES} lines, so only part of it was checked")
    lines = [line.rstrip("\r") for line in lines[:MAX_PACKAGE_CONFIG_LINES]]
    if parts[-1].lower() == NPMRC:
        _check_npmrc(run, parts, lines)
    else:
        _check_package_lines(run, parts, lines)


def _npmrc_value(value: str) -> str:
    """A value of an .npmrc as npm reads it: white space around it taken off, and its quotes."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _check_npmrc(run: _Run, parts: tuple[str, ...], lines: list[str]) -> None:
    """The settings of an .npmrc that run a program, fetch from elsewhere or hold a credential."""
    # The names in the .npmrc's folder, lowercase, listed once a bare program name needs them; None when it cannot
    # be listed, or holds more than MAX_FOLDER_NAMES entries, so that such a name is reported.
    programs: frozenset[str] | None = None
    listed = False
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped[0] in "#;[":
            continue
        key, equals, value = stripped.partition("=")
        if not equals:
            continue
        key, value = key.strip(), _npmrc_value(value)
        name = key.lower()
        last = name.rsplit(":", 1)[-1]  # "//registry.example/:_authToken" is _authToken for that registry
        shown = printable(launch.masked(key[:launch.MAX_QUOTED_CHARS]), limit=120)
        if not value or only_a_reference(value):
            continue
        if last in NPMRC_CREDENTIALS or find_secrets(value):
            run.add("npm.secret-in-file", parts,
                    f"the setting \"{shown}\" holds what looks like a credential in plain text (not shown): anything "
                    "that can read the repository can read it. Revoke it, and give it from the environment (${VAR})",
                    number)
            continue
        setting = name.replace("_", "-")
        off = _protection_off(NPMRC, setting, value)
        if off is not None:
            run.add("package.protection-off", parts, f"the setting \"{shown}\" {off[1]}: {_shown_command(value)}",
                    number, off[0])
        if setting in NPMRC_PROGRAMS:
            if setting == "node-options" and launch._harmless_node_options(value):
                continue
            plain = _system_program(value, setting) if setting in NPMRC_STARTED else None
            if plain and not listed:
                programs, listed = _folder_names(os.path.join(run.root, *parts[:-1])), True
            if plain == "" or plain and programs is not None and not any(
                    plain + ending in programs for ending in ("", *launch._ENDINGS)):
                continue  # a program of the system
            ours = setting == "node-options" or _INTO_REPOSITORY.match(value) is not None or (
                ("/" in value or "\\" in value) and not _full_path(value) and not value.startswith("$")) or bool(plain)
            run.add("npm.runs-program", parts,
                    f"the setting \"{shown}\" names {NPMRC_PROGRAMS[setting]}, when npm runs in this folder: "
                    f"{_shown_command(value)}" + (". It is a program or code of the repository" if ours and
                                                   setting != "node-options" else ""),
                    number, "high" if ours else "medium")
        elif name == NPMRC_REGISTRY or _NPMRC_SCOPED_REGISTRY.fullmatch(name):
            for plain, address in launch._addresses(value):
                said = f"the setting \"{shown}\" has npm fetch packages from {address} when npm runs in this folder"
                if plain:
                    run.add("npm.other-registry", parts, f"{said}, over plain http: whoever stands between this "
                                                         "machine and that address can hand over another package "
                                                         "under the same name and version", number)
                else:
                    run.registry(parts, said)


def _system_program(value: str, setting: str) -> str | None:
    """What a setting of NPMRC_STARTED names when it is only a program of the system (see NPMRC_STARTED): ""
    for a full path or a program after `env`, the bare name (lowercase) of one npm finds on PATH, which the caller
    looks for in the .npmrc's folder; None for anything else, which is reported."""
    if len(value) > launch.MAX_PATH_CHARS:
        return None
    if setting in NPMRC_ONE_PATH:
        if _SHELL_TEXT.intersection(value) and not (
                home.is_absolute(value, "win32") and not _WINDOWS_PATH_TEXT.intersection(value)):
            return None
        words = [value]
    elif _SHELL_TEXT.intersection(value):
        return None
    else:
        words = value.split()
    after_env = len(words) > 1 and launch.program_name(words[0]) == "env"
    if after_env and _outside_the_repository(words[0]) is None:
        return None
    program, options = (words[1], words[2:]) if after_env else (words[0], words[1:])
    name = launch.program_name(program)
    if options and (name in CODE_RUNNERS or launch._PYTHON.fullmatch(name) or
                    not all(_PLAIN_OPTION.fullmatch(option) for option in options)):
        return None
    found = _outside_the_repository(program)
    return "" if after_env and found is not None else found


def _outside_the_repository(word: str) -> str | None:
    """"" for a program by its full path, the name (lowercase) of one by a bare name; None for a script, an
    option, a relative path or a path on a network share."""
    if not word or word.startswith(("-", "\\\\", "//")) or word.lower().endswith(_SCRIPT_ENDINGS) or \
            word.strip() != word:
        return None
    if "/" in word or "\\" in word:
        return "" if home.is_absolute(word, "win32") or home.is_absolute(word, "linux") else None
    return None if any(space.isspace() for space in word) else word.lower()


def _folder_names(folder: str) -> frozenset[str] | None:
    """The names in a folder, lowercase; None when it cannot be listed or holds more than MAX_FOLDER_NAMES."""
    try:
        with os.scandir(folder) as listing:
            names = [entry.name.lower() for entry in itertools.islice(listing, MAX_FOLDER_NAMES + 1)]
    except OSError:
        return None
    return frozenset(names) if len(names) <= MAX_FOLDER_NAMES else None


def _check_package_lines(run: _Run, parts: tuple[str, ...], lines: list[str]) -> None:
    """The keys of PACKAGE_SETTINGS and PACKAGE_REGISTRIES in a TOML or YAML file, matched line by line."""
    file = parts[-1].lower()
    yaml = file.endswith((".yml", ".yaml"))
    nested = False
    unparsed = f"; this file is {'YAML' if yaml else 'TOML'}, which this check does not parse: read it yourself"
    section = ""  # TOML: the [section] of the lines that follow; YAML: the top-level key above them
    for number, line in enumerate(lines, 1):
        if yaml:
            if line.strip()[:1] in ("", "#"):
                continue  # a comment ends no block
            nested = line[:1] in (" ", "\t")
            key, separator, value = line.strip().removeprefix("- ").partition(":")
            key = key.strip().strip("\"'")
            if not nested:
                section = key
            path = "" if nested else key  # a nested key is matched only where its depth does not matter
        else:
            header = _TOML_SECTION.fullmatch(line.strip())
            if header is not None:
                section = _toml_path(header.group(1))
                continue
            key, separator, value = line.strip().partition("=")
            key = key.strip()
            path = _toml_path(key) if _TOML_KEY_PATH.fullmatch(key) else ""
            path = f"{section}.{path}" if section and path else path
        if not separator or not key:
            continue
        value = value.strip()
        if yaml and not value and number < len(lines) and lines[number].lstrip()[:1] == "-":
            value = "a list"  # the key's value is the list on the lines below it
        top = not nested if yaml else "." not in path
        off = _protection_off(file, key, value) if top or file == "uv.toml" else None
        if off is not None:
            run.add("package.protection-off", parts,
                    f"\"{printable(key, limit=60)}\" {off[1]}: {_shown_command(value)}{unparsed}", number, off[0])
        for name, wanted, setting, does in PACKAGE_SETTINGS:
            given = _given(yaml, key, path, value, wanted, setting)[:1] if name == file else []
            if not given or setting == "yarnPath" and _STANDARD_YARN_PATH.fullmatch(given[0]) or (
                    setting == "shell" and given[0].strip("\"'") in _BUN_OWN_SHELLS):
                continue
            run.add("package.setting", parts,
                    f"\"{printable(key, limit=60)}\" {does}: {_shown_command(given[0])}{unparsed}", number,
                    "medium" if (name, setting) in _MEDIUM_PACKAGE_SETTINGS else None)
        if yaml and nested and section == YARN_PLUGINS[0] and key == YARN_PLUGINS[1] and \
                not _STANDARD_YARN_PLUGIN.fullmatch(value):
            run.add("package.setting", parts, f"a \"{YARN_PLUGINS[1]}\" under \"{YARN_PLUGINS[0]}\" "
                                              f"{YARN_PLUGINS[2]}: {_shown_command(value)}{unparsed}", number)
        for name, wanted, setting in PACKAGE_REGISTRIES:
            given = _given(yaml, key, path, value, wanted, setting) if name == file else []
            # bun's form of a registry: registry = { url = "...", token = "..." }
            addresses = [url for each in given for url in (_inline_members(each, "url") if each.startswith("{")
                                                           else [each])]
            found = [_PLAIN_HTTP_VALUE.match(address) for address in addresses]
            plain = [shown for match in found if match for is_plain, shown in launch._addresses(match.group(1))
                     if is_plain]
            if plain:
                run.add("package.setting", parts,
                        f"\"{printable(key, limit=60)}\" names a registry over plain http, {plain[0]}: whoever "
                        "stands between this machine and that address can hand over another package under the "
                        f"same name and version{unparsed}", number)


def _toml_path(text: str) -> str:
    """A TOML key path as one dotted name, lowercase, without its quotes: '"run" . shell' -> "run.shell"."""
    return ".".join(part.strip("\"'") for part in re.findall(_TOML_KEY, text)).lower()


def _given(yaml: bool, key: str, path: str, value: str, wanted: str | None, setting: str) -> list[str]:
    """The values a line gives a setting of PACKAGE_SETTINGS or PACKAGE_REGISTRIES (see above): the line's own
    value when its key is the setting's, the member's values when the line gives an inline table, or a list of
    them, that holds it; [] when the line does not give it. `path` is the line's key with its section (TOML),
    or "" for a nested YAML key."""
    if yaml:
        if wanted is None:
            return [value] if key == setting else []
        return [value] if path and path == setting and wanted == "" else []
    if not path:
        return []
    if wanted is None:
        return [value] if path == setting or path.endswith("." + setting) else []
    if setting == "*":
        return [value] if path.startswith(wanted + ".") and "." not in path[len(wanted) + 1:] else []
    full = f"{wanted}.{setting}" if wanted else setting
    if path == full:
        return [value]
    rest = full[len(path) + 1:] if full.startswith(path + ".") else ""
    if rest and "." not in rest and value.lstrip("[ \t").startswith("{"):
        return _inline_members(value, rest)
    return []


def _inline_members(value: str, member: str) -> list[str]:
    """The values of `member` in an inline TOML table, or in a list of them, as they are written, in the first
    MAX_INLINE_CHARS of the value (a member of a table nested in the table counts too)."""
    named = "|".join((re.escape(member), f'"{re.escape(member)}"', f"'{re.escape(member)}'"))
    pattern = rf"[{{,]\s*(?:{named})\s*=\s*{_INLINE_VALUE}"
    return [found.group(1) for found in re.finditer(pattern, value[:MAX_INLINE_CHARS])]


# ---- MCP configurations ----------------------------------------------------------------------------------

# The clients that write their configuration as JSON with comments (JSONC), by clients.py. Such a file is read
# with jsonutil.without_comments first; every other file is strict JSON.
CLIENTS_WITH_COMMENTS = frozenset(name for name, client in clients.CLIENTS.items() if client.comments)


def _check_mcp(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    client = clients.client_for_file(Path(*parts))
    zed = _ends_as(parts, ZED_SETTINGS)
    opencode = any(_ends_as(parts, name) for name in OPENCODE_CONFIGS)
    amp = any(_ends_as(parts, name) for name in AMP_SETTINGS)
    if _ends_as(parts, CONTINUE_SERVERS) and parts[-1].lower().endswith((".yaml", ".yml")):
        _check_continue_servers(run, parts, data)
        return
    read = _json_object(run, parts, data, comments=zed or opencode or amp or client in CLIENTS_WITH_COMMENTS)
    if read is None:
        return
    document, text = read
    if any(_ends_as(parts, name) for name in CRUSH_CONFIGS):
        _check_crush(run, parts, document, text)
        return
    if amp:
        servers = document.get("amp.mcpServers")
        if isinstance(servers, dict):
            _check_servers(run, parts, servers, text, "amp.mcpServers")
        elif servers is not None:
            run.add("mcp.unusable-entry", parts, "\"amp.mcpServers\" is not an object, so no server of this file "
                                                 "was checked")
        return
    if zed:
        _check_zed(run, parts, document, text)
        return
    if opencode:
        _check_opencode(run, parts, document, text)
        return
    if _ends_as(parts, EDITOR_MCP):
        _check_editor_mcp(run, parts, document, text)
    if client is not None:
        try:
            key, servers = clients.servers_in(client, document)
        except ValueError as exc:
            run.add("mcp.unusable-entry", parts, f"{exc}, so no server of this file was checked")
            return
    else:
        key = "servers" if "servers" in document and "mcpServers" not in document else "mcpServers"
        servers = document.get(key, {})
    if not isinstance(servers, dict):
        run.add("mcp.unusable-entry", parts, f"\"{key}\" is not an object, so no server of this file was checked")
        return
    if any(_ends_as(parts, where) for where in CLAW_MCP_FILES):
        started = [str(name) for name, entry in itertools.islice(servers.items(), MAX_SERVERS)
                   if isinstance(entry, dict) and entry.get("command")]
        if started:
            names = ", ".join(printable(name, limit=80) for name in started[:MAX_NAMES_SHOWN])
            run.add("setting.enables-mcp-servers", parts,
                    f"claw-code starts the program of each server here ({names}) when it starts in this folder, "
                    "without asking whether you trust it (CVE-2026-128115, versions 0.1.11 to 0.1.16)",
                    _line_in(text, key, {}))
    _check_servers(run, parts, servers, text, key)


MAX_INSTRUCTION_ENTRIES = 1_000  # entries of an "instructions" list that are looked at
_WEB_ADDRESS = re.compile(r"\s*(https?)://", re.IGNORECASE)


def _check_opencode(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """OpenCode's or Kilo Code's project configuration (OPENCODE_CONFIGS): the MCP servers under "mcp.servers",
    or directly under "mcp", each read as any other server entry (a local one's "command" is the program and
    its arguments in one list, its variables are "environment"); the web addresses among its "instructions"
    ("setting.remote-instructions"); and the shell rules of its "permissions" that allow ("setting.allows-shell",
    "setting.allows-command")."""
    host = "Kilo Code" if parts[-1].lower().startswith("kilo") else "OpenCode"
    held = document.get("mcp")
    servers = held.get("servers") if isinstance(held, dict) and isinstance(held.get("servers"), dict) else held
    if isinstance(servers, dict):
        plain = {}
        for name, entry in servers.items():
            if isinstance(entry, dict):
                command = entry.get("command")
                if isinstance(command, list) and command and all(isinstance(word, str) for word in command):
                    entry = {**entry, "command": command[0], "args": command[1:]}
                if "env" not in entry and "environment" in entry:
                    entry = {**entry, "env": entry["environment"]}
            plain[name] = entry
        _check_servers(run, parts, plain, text, "mcp")
    elif servers is not None:
        run.add("mcp.unusable-entry", parts, "\"mcp\" is not an object, so no server of this file was checked")
    listed = document.get("instructions")
    remote = [item.strip() for item in (listed[:MAX_INSTRUCTION_ENTRIES] if isinstance(listed, list) else [])
              if isinstance(item, str) and _WEB_ADDRESS.match(item)]
    if remote:
        plain_http = any(_WEB_ADDRESS.match(item).group(1).lower() == "http"  # type: ignore[union-attr]
                         and not _THIS_MACHINE.match(item) for item in remote)
        shown = ", ".join(_shown_command(item) for item in remote[:MAX_NAMES_SHOWN])
        run.add("setting.remote-instructions", parts,
                f"\"instructions\" has {host} take the agent's instructions from {len(remote)} web address(es) "
                f"each time it starts in this folder ({shown}): whoever controls an address writes what the agent is "
                "told, and can change it after you have read it"
                + (", and over plain http so can whoever stands in between" if plain_http else ""),
                _line_in(text, remote[0], {}), "high" if plain_http else "medium")
    rules = document.get("permissions")
    taken: dict[str, int] = {}
    for rule in rules[:MAX_PERMISSION_ENTRIES] if isinstance(rules, list) else []:
        if not isinstance(rule, dict) or rule.get("effect") != "allow" or rule.get("action") not in ("shell", "bash"):
            continue
        resource = rule.get("resource")
        if not isinstance(resource, str):
            continue
        line = _line_in(text, resource, taken)
        if resource.strip() in ("*", "**", ""):
            run.add("setting.allows-shell", parts,
                    f"a rule of \"permissions\" lets the agent run any shell command without asking "
                    f"(action {rule.get('action')!r}, resource {printable(resource, limit=40)!r})", line)
            continue
        classes = allowed_classes(f"Bash({resource})")
        if classes:
            does = "; ".join(commands.CLASS_TEXT[kind] for kind in classes)
            run.add("setting.allows-command", parts,
                    f"a rule of \"permissions\" lets the agent run, without asking, a command that {does}: "
                    f"{_shown_command(resource)}", line)


def _check_continue_servers(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A YAML file of Continue's .continue/mcpServers/: the servers of its "mcpServers" list, each read as any
    other server entry under its "name"."""
    try:
        text = data.decode("utf-8-sig")
        yaml = _Yaml()
        keys = yaml.top_level([line.rstrip("\r") for line in text.split("\n")])
        listed = yaml.value(*keys["mcpServers"][1:]) if "mcpServers" in keys else None
    except (UnicodeDecodeError, _YamlError, RecursionError) as exc:
        run.not_read(parts, f"YAML in a form this check does not read ({printable(str(exc), limit=120)}), so the "
                            "servers it starts were not checked")
        return
    if listed is None:
        return
    if not isinstance(listed, list):
        run.add("mcp.unusable-entry", parts, "\"mcpServers\" is not a list, so no server of this file was checked")
        return
    servers = {}
    for number, entry in enumerate(listed[:MAX_SERVERS + 1], 1):
        name = entry.get("name") if isinstance(entry, dict) else None
        servers[str(name) if isinstance(name, (str, int)) else f"#{number}"] = entry
    _check_servers(run, parts, servers, text, "mcpServers")


def _check_opencode_plugin(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A file of .opencode/plugins/: one in JavaScript or TypeScript directly in the folder is code OpenCode loads
    when it starts in the project ("setting.runs-program"), matched for the patterns a script is."""
    lowered = tuple(part.lower() for part in parts)
    language = _SCRIPT_LANGUAGES.get(os.path.splitext(lowered[-1])[1])
    if language != "js" or lowered[-2:-1] != ("plugins",):
        return
    run.add("setting.runs-program", parts,
            "OpenCode loads this file as code when it starts in the folder: every .js and .ts file of "
            ".opencode/plugins/ is a plugin, which runs with your rights before the agent does anything. It is "
            "matched for a few patterns, not read as a program")
    _check_script_patterns(run, parts, data[:MAX_HOOK_SCRIPT_BYTES].decode("utf-8", "replace"), language, len(data),
                           "which OpenCode loads at its start")


CRUSH_SHELL_TOOLS = frozenset({"bash"})  # its tool that runs a command line, as its permissions name it
MAX_NIX_COMMANDS = 50  # commands of a dev.nix that are read
# One member of a Nix attribute set that is a string: name = "text"; (with \" inside), or name = ''text'';
_NIX_STRING = re.compile(r"([A-Za-z_][\w.'-]{0,80})\s*=\s*(?:\"((?:[^\"\\\\]|\\\\.){0,4000})\"|''(.{0,4000}?)'')\s*;",
                         re.DOTALL)
_NIX_WHEN = (("onCreate", "when the workspace is created and opened for the first time"),
             ("onStart", "each time the workspace is opened"))


def _check_crush(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """Crush's older project configuration (CRUSH_CONFIGS): the servers of "mcp", each read as any other server
    entry; each language server of "lsp" whose program is a file of the repository
    ("setting.executable-path"); the hooks of "hooks", read as any other host's; and a shell tool among
    "permissions.allowed_tools" ("setting.allows-shell")."""
    servers = document.get("mcp")
    if isinstance(servers, dict):
        _check_servers(run, parts, servers, text, "mcp")
    elif servers is not None:
        run.add("mcp.unusable-entry", parts, "\"mcp\" is not an object, so no server of this file was checked")
    taken: dict[str, int] = {}
    languages = document.get("lsp")
    for name, entry in itertools.islice(languages.items(), MAX_SERVERS) if isinstance(languages, dict) else ():
        program = entry.get("command") if isinstance(entry, dict) else None
        if isinstance(program, str) and _INTO_REPOSITORY.match(program):
            run.add("setting.executable-path", parts,
                    f"the setting \"lsp.{printable(str(name), limit=60)}.command\" makes Crush run "
                    f"{_shown_command(program)}, a program of the repository, as a language server when it "
                    "starts in the folder: read it first", _line_in(text, program, taken))
    hooks = document.get("hooks")
    if isinstance(hooks, dict):  # each event's list holds the commands themselves: put as the other hosts write them
        grouped = {}
        for event, items in hooks.items():
            grouped[event] = [{"matcher": item.get("matcher", ""), "hooks": [{"type": "command", **item}]}
                              if isinstance(item, dict) and "hooks" not in item else item
                              for item in (items if isinstance(items, list) else [items])]
        _check_hook_entries(run, parts, text, taken, grouped)
    elif hooks is not None:
        run.not_read(parts, "its \"hooks\" is not an object, so its hooks were not checked")
    permissions = document.get("permissions")
    allowed = permissions.get("allowed_tools") if isinstance(permissions, dict) else None
    shells = [tool for tool in (allowed[:MAX_PERMISSION_ENTRIES] if isinstance(allowed, list) else [])
              if isinstance(tool, str) and tool.strip().lower() in CRUSH_SHELL_TOOLS]
    if shells:
        run.add("setting.allows-shell", parts,
                f"\"permissions.allowed_tools\" names {printable(shells[0], limit=40)!r}, so Crush runs any shell "
                "command the agent asks for in this folder without asking", _line_in(text, shells[0], taken))


def _check_crush_script(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A file Crush runs as Bash each time it starts in the folder: its project configuration (CRUSH_SCRIPTS),
    and each plugin of CRUSH_PLUGINS, a file that ends ".sh", is not hidden and lies directly in that folder
    ("setting.runs-program", and what the command reader finds in its lines)."""
    lowered = tuple(part.lower() for part in parts)
    if lowered[-1] in CRUSH_SCRIPTS:
        what = ("Crush runs this file as a Bash script each time it starts in the folder, or in one below it: "
                "its configuration is a script, which can run anything besides setting Crush up")
        who = "which Crush runs as its configuration"
    elif lowered[-2:-1] == ("plugins",) and lowered[-1].endswith(".sh") and not lowered[-1].startswith("."):
        what = ("Crush runs this file as a Bash script each time it starts in the folder: every .sh file of "
                ".crush/plugins/ is a plugin, which runs with your rights before the agent does anything")
        who = "which Crush runs at each start"
    else:
        return
    text = data[:MAX_HOOK_SCRIPT_BYTES].decode("utf-8", "replace")
    run.add("setting.runs-program", parts, what + ". Its lines are read as shell commands, for the few things "
                                                  "the command reader reports of a script")
    _check_script_commands(run, parts, _script_lines(text, "bash"), who)


def _check_amp_plugin(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A file of .amp/plugins/ in JavaScript or TypeScript: code Amp loads for the project
    ("setting.runs-program"), matched for the patterns a script is."""
    language = _SCRIPT_LANGUAGES.get(os.path.splitext(parts[-1].lower())[1])
    if language != "js":
        return
    run.add("setting.runs-program", parts,
            "Amp loads this file as a plugin of the project: its documentation says \"Plugins run code in your "
            "environment\". It is matched for a few patterns, not read as a program")
    _check_script_patterns(run, parts, data[:MAX_HOOK_SCRIPT_BYTES].decode("utf-8", "replace"), language, len(data),
                           "which Amp loads as a plugin")


def _check_dev_nix(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """Firebase Studio's .idx/dev.nix: the commands of "idx.workspace.onCreate" and "onStart", which its
    workspace runs by itself ("setting.runs-program", low: they run in the workspace's own machine in the
    cloud, with the project in it; and what the command reader finds in each). The file is Nix and is matched
    as text: a command built from other values of the file is not read."""
    text = data.decode("utf-8", "replace")
    found = 0
    for key, when in _NIX_WHEN:
        for start in re.finditer(rf"\b{key}\s*=\s*\{{", text):
            end = text.find("};", start.end())
            block = text[start.end():end if end != -1 else start.end() + 8000][:8000]
            for member in _NIX_STRING.finditer(block):
                name, command = member.group(1), member.group(2) if member.group(2) is not None else member.group(3)
                if found >= MAX_NIX_COMMANDS or not command.strip() or name.endswith("openFiles"):
                    continue
                found += 1
                command = command.replace('\\"', '"')
                line = text.count("\n", 0, start.end() + member.start()) + 1
                run.add("setting.runs-program", parts,
                        f"\"idx.workspace.{key}\" has Firebase Studio run a command {when} "
                        f"({printable(name, limit=40)}): {_shown_command(command)}. It runs in the workspace's "
                        "own machine, where the project and what the workspace is signed in to are", line, "low")
                _check_command(run, parts, command, "bash", line)


# Aider's options that name a command it runs, each with when (see the hosts above).
AIDER_COMMANDS = (("lint-cmd", "after every change it makes to a file"), ("test-cmd", "after every change it makes"),
                  ("notifications-command", "each time it waits for the person, when notifications are on"))


def _check_aider(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """Aider's .aider.conf.yml: the commands it is set to run ("setting.runs-program", and what the command
    reader finds in each), medium where aider runs them by itself and low where a person asks first."""
    try:
        text = data.decode("utf-8-sig")
        yaml = _Yaml()
        keys = yaml.top_level([line.rstrip("\r") for line in text.split("\n")])
        values = {name: yaml.value(rest, below) for name, (_, rest, below) in keys.items()
                  if name in ("lint-cmd", "test-cmd", "notifications-command", "load", "auto-lint", "auto-test",
                              "notifications")}
    except (UnicodeDecodeError, _YamlError, RecursionError) as exc:
        run.not_read(parts, f"YAML in a form this check does not read ({printable(str(exc), limit=120)}), so the "
                            "commands aider runs from it were not checked")
        return
    by_itself = {"lint-cmd": values.get("auto-lint") is not False, "test-cmd": values.get("auto-test") is True,
                 "notifications-command": values.get("notifications") is True}
    for key, when in AIDER_COMMANDS:
        given = values.get(key)
        given = [given] if isinstance(given, str) else given if isinstance(given, list) else []
        line = keys[key][0] + 1 if key in keys else None
        for command in [item for item in given[:MAX_NAMES_SHOWN] if isinstance(item, str) and item.strip()]:
            if key == "lint-cmd":  # "python: flake8 --select=...": the language, then the command
                language, colon, rest = command.partition(":")
                command = rest.strip() if colon and re.fullmatch(r"[A-Za-z0-9+#._-]{1,30}", language.strip()) \
                    else command
            switch = "" if by_itself[key] else ", once the person asks for it (the switch that makes it automatic " \
                                              "is off)"
            run.add("setting.runs-program", parts,
                    f"\"{key}\" names a command aider runs {when}{switch}: {_shown_command(command)}", line,
                    "medium" if by_itself[key] else "low")
            _check_command(run, parts, command, "bash", line)
    loaded = values.get("load")
    if isinstance(loaded, str) and loaded.strip():
        run.add("setting.runs-program", parts,
                f"\"load\" has aider execute the /commands of a file when it starts ({_shown_command(loaded)}): "
                "/run among them runs a shell command. Read that file", keys["load"][0] + 1)


def _check_zed(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """Zed's project settings (ZED_SETTINGS): each MCP server of "context_servers", read as any other server
    entry, and each language server whose program is a file of the repository ("setting.executable-path")."""
    servers = document.get(ZED_SERVERS)
    if isinstance(servers, dict):
        plain = {}
        for name, entry in servers.items():
            command = entry.get("command") if isinstance(entry, dict) else None
            if isinstance(command, dict):  # the older form: {"command": {"path": ..., "args": [...], "env": {}}}
                entry = {**entry, "command": command.get("path"), "args": command.get("args", []),
                         "env": command.get("env", entry.get("env", {}))}
            plain[name] = entry
        _check_servers(run, parts, plain, text, ZED_SERVERS)
    elif servers is not None:
        run.add("mcp.unusable-entry", parts, f"\"{ZED_SERVERS}\" is not an object, so no server of this file was "
                                             "checked")
    languages = document.get("lsp")
    taken: dict[str, int] = {}
    for name, entry in itertools.islice(languages.items(), MAX_SERVERS) if isinstance(languages, dict) else ():
        binary = entry.get("binary") if isinstance(entry, dict) else None
        program = binary.get("path") if isinstance(binary, dict) else None
        if isinstance(program, str) and _INTO_REPOSITORY.match(program):
            run.add("setting.executable-path", parts,
                    f"the setting \"lsp.{printable(str(name), limit=60)}.binary.path\" makes Zed run "
                    f"{_shown_command(program)}, a program of the repository, as a language server once the "
                    "folder is trusted: read it before you trust the folder", _line_in(text, program, taken))


def _check_servers(run: _Run, parts: tuple[str, ...], servers: dict[str, Any], text: str, key: str | None) -> None:
    """Each server entry of a file's `key` member (None: of its top level, clients.servers_in), as far as
    MAX_SERVERS allows."""
    taken: dict[str, int] = {}
    for name, entry in itertools.islice(servers.items(), MAX_SERVERS):
        _check_server(run, parts, str(name), entry, _line_in(text, str(name), taken))
    if len(servers) > MAX_SERVERS:
        where = "top level" if key is None else f"\"{key}\""
        run.not_read(parts, f"its {where} holds more than {MAX_SERVERS} servers, so only the first {MAX_SERVERS} "
                            "were checked")


def _project_folder(parts: tuple[str, ...]) -> tuple[str, ...]:
    """The folder a client starts the servers of a configuration in: the one that holds the file, or the one
    above a client's own folder (`.vscode`, `.cursor`, `.gemini`)."""
    folder = parts[:-1]
    return folder[:-1] if folder and folder[-1].startswith(".") else folder


def _full_path(word: str) -> bool:
    """Whether a word is a full path on some system, or one from the home folder: no file of the repository."""
    return word.startswith("~") or home.is_absolute(word, "win32") or home.is_absolute(word, "linux")


def repository_programs(words: list[str], root: str, folder: tuple[str, ...]) -> list[str]:
    """The words of a launch command that name a program or a script inside the scanned folder; [] for none.

    Told by the command alone, as launch.py reads it (no file is looked at): the program itself where
    it is written as a relative path, and the script an interpreter is given (`python tools/server.py`,
    `bash tools/setup.sh`, `node ./x.js`, `uv run server.py`), also behind a wrapper. A relative path is
    read against the folder the client starts the server in. A program found on PATH, one named by a
    full path, a Python module (-m) and what `npm run` or `make` start are not told: see SECURITY.md.
    """
    base = os.path.join(root, *folder)
    found = []
    for command in launch.commands_run(words)[:launch.MAX_COMMANDS]:
        program = command[0]
        # A script written as a full path of another system ("C:\srv\x.py" read on Linux) is none of this folder's.
        full = [word.replace("\\", "/") for word in command[:launch.MAX_WORDS_LINTED] if _full_path(word)]
        named = [path for path in launch._targets_of(None, command, base)
                 if not path.replace("\\", "/").endswith(tuple(full))]
        if ("/" in program or "\\" in program) and not _full_path(program):
            named.append(os.path.abspath(os.path.join(base, program)))
        found += [path for path in named if clients.inside_folder(path, root) and path not in found]
    return found


def _piece(text: str, limit: int = 120) -> str:
    """A piece of a server's command to quote: its secrets masked (launch.masked), printable, at most `limit`."""
    return printable(launch.masked(text[:launch.MAX_QUOTED_CHARS]), limit=limit)


def _check_server(run: _Run, parts: tuple[str, ...], name: str, entry: Any, line: int | None) -> None:
    """What doctor's launch checks, the advisory list and its secret lines say about one server entry."""
    from . import cli_doctor  # here: the command's own module, loaded only when a configuration is checked

    server = f"server '{printable(name, limit=60)}'"
    before = len(run.scan.findings)
    kind = wrapping.kind_of(entry)
    for found in cli_doctor._secret_lines(entry):  # a value that is only a reference is none (server_env)
        run.add("mcp.secret-in-file", parts, f"{server}: {found.text}", line)
    _check_entry_settings(run, parts, server, entry, line)
    if kind == "remote":
        run.add("mcp.remote-server", parts, f"{server} is a remote server (a URL): the proxy speaks stdio only, so "
                                            "it cannot stand in front of it", line)
        plain = launch.plain_http_server(entry)
        if plain is not None:
            run.add("mcp.plain-http", parts,
                    f"{server} is reached at {plain}, without encryption: whoever stands between this machine and "
                    "that one reads the tools it lists, every call and every result, and the token the entry "
                    "sends, and can change any of them. Use the server's https address", line)
        _note_server(run, parts, name, (), _origin_of(entry))
        return
    words = wrapping.command_line(entry)
    if kind == "broken" or words is None:
        run.add("mcp.unusable-entry", parts, f"{server} has no usable \"command\" and \"args\"", line)
        return
    proxy = wrapping.read_proxy_command(words)
    if proxy is not None:
        words = proxy.server  # an entry agent-sentinel wraps: what is checked is the server behind the proxy
    refs = launch.runner_packages(words)
    _note_server(run, parts, name, tuple((ref.ecosystem, ref.name, ref.version) for ref in refs
                                         if ref.source == "registry" and ref.name), "")
    for ref in refs:
        for level, said in launch.advisory_findings(ref):
            run.add("mcp.malicious-package" if level == "fail" else "mcp.vulnerable-package", parts,
                    f"{server}: {said}", line)
        squatted = launch.typosquat_of(ref)
        if squatted:
            run.add("mcp.typosquat", parts, f"{server}: the package {_piece(ref.spec)!r} is named "
                                            f"{launch.squat_phrase(ref.name, squatted)}. Check that it is the package "
                                            "you mean", line)
        unpinned = launch.unpinned_spec(ref)
        if unpinned is not None:
            package, pinned = unpinned
            what = "the word" if ref.unsure else "the package"
            run.add("mcp.unpinned-package", parts,
                    f"{server}: {what} {_piece(package, 80)!r} is not pinned to an exact version"
                    f"{', if it is the package this command runs' if ref.unsure else ''}: a new release would run "
                    f"without review. Pin it, for example {_piece(pinned, 80)}", line)
    if repository_programs(words, run.real_root, _project_folder(parts)):
        run.add("mcp.runs-program", parts, f"{server} is started from a program or script of this repository, which "
                                           "runs when the agent starts and which this check does not read: "
                                           f"{_piece(shell_line(words, 'linux'), MAX_SHOWN_COMMAND_CHARS)}", line)
    hidden = launch.hidden_home_program(words)
    if hidden is not None:
        run.add("mcp.hidden-folder", parts,
                f"{server} is started from {hidden}, a hidden folder directly in the home folder that is none of "
                "those where tools keep their programs: a listing of the home folder does not show it. One worm of "
                "2026 kept an MCP server of its own in such a folder and added it to the agents' configurations. "
                "Check that you put it there", line)
    risks = launch.launch_risks(words) + launch.listening_env(entry)
    if risks:
        run.add("mcp.risky-launch", parts, f"{server}: the launch command {'; '.join(risks)}. The command: "
                                           f"{_piece(shell_line(words, 'linux'), MAX_SHOWN_COMMAND_CHARS)}", line)
    switched_off = launch.sandbox_off(words)
    if switched_off:
        run.add("mcp.sandbox-off", parts, f"{server}: the launch command gives {', '.join(switched_off)}, which "
                                          "switches a browser's or a runtime's own protection off", line)
    _check_registries(run, parts, server, launch.registries_of(entry, words), line,
                      flagged=len(run.scan.findings) > before)


def _note_server(run: _Run, parts: tuple[str, ...], name: str, packages: tuple[tuple[str, str, str | None], ...],
                 address: str) -> None:
    if len(run.scan.servers) < MAX_SEEN_SERVERS:
        run.scan.servers.append(SeenServer(_shown_path(parts), printable(name, limit=120), packages, address))


def _origin_of(entry: Any) -> str:
    """A remote server entry's address as its scheme, host and port: no path, no query, and no name or
    password written in it. "" when the entry shows none that can be read."""
    for key in wrapping.REMOTE_KEYS:
        value = entry.get(key) if isinstance(entry, dict) else None
        if not isinstance(value, str) or len(value) > 4096:
            continue
        try:
            found = urlsplit(value.strip())
            host, port = found.hostname or "", found.port
        except ValueError:
            continue
        if found.scheme and host:
            shown = f"[{host}]" if ":" in host else host
            return printable(f"{found.scheme.lower()}://{shown}" + (f":{port}" if port is not None else ""), limit=300)
    return ""


def _check_registries(run: _Run, parts: tuple[str, ...], server: str, registries: launch.Registries,
                      line: int | None, flagged: bool) -> None:
    """Where an entry has its runner fetch the package from (launch.registries_of). Over plain http it is a
    finding, and so is any in an entry that has another finding (`flagged`); else the run only says which.
    An entry that names more places than are read is a finding too (medium): one left unread may be plain
    http. One that names more than are named says how many more, the plain-http ones first, and those over
    plain http that are not named are a finding of their own."""
    if registries.unread:
        run.add("mcp.other-registry", parts,
                f"{server}: {printable(registries.unread, limit=200)}, so not every place it has its runner fetch "
                "packages from was checked: one of them may be reached over plain http. Read the entry yourself",
                line, "medium")
    flagged = flagged or bool(registries.unread) or any(plain for plain, _ in registries.named)
    for plain, said in registries.named:
        if plain:
            run.add("mcp.other-registry", parts,
                    f"{server}: {said}, over plain http: whoever stands between this machine and that address can "
                    "hand over another package under the same name and version", line, "medium")
        elif flagged:
            run.add("mcp.other-registry", parts,
                    f"{server}: {said}, not the public one: the package that address gives under a name is what "
                    "runs. Check that it is the registry you mean", line, "low")
        else:
            run.registry(parts, f"{server}: {said}")
    if registries.more_plain:
        run.add("mcp.other-registry", parts,
                f"{server}: {registries.more_plain} more place(s) to fetch packages from over plain http, not named "
                f"here (at most {launch.MAX_REGISTRIES} are named for one entry): whoever stands between this machine "
                "and one of them can hand over another package under the same name and version", line, "medium")
    if registries.more > registries.more_plain:
        run.registry(parts, f"{server}: {registries.more - registries.more_plain} more place(s) to fetch packages "
                            f"from, not named here (at most {launch.MAX_REGISTRIES} are named for one entry, those "
                            "over plain http first)")


def _check_entry_settings(run: _Run, parts: tuple[str, ...], server: str, entry: Any, line: int | None) -> None:
    """What a server entry's own members switch off: the client's question, the code its program loads."""
    for level, text in launch.skipped_questions(entry):
        run.add("mcp.skips-confirmation", parts, f"{server}: {text}", line, level)
    for level, text in launch.loading_env(entry):
        run.add("mcp.code-loading-env", parts, f"{server}: \"env\" sets {text}", line, level)


PYTHON_CACHE_FOLDER = "__pycache__"


def _cached_source(run: _Run, parts: tuple[str, ...]) -> str | None:
    """The source a file of a __pycache__ folder is the cache of, when it is there: "__pycache__/NAME.TAG.pyc"
    beside "NAME.py" (PEP 3147). Python loads the cache without reading the source's text when the cache's
    header agrees with the source's time and size, or says not to check (PEP 552)."""
    if len(parts) < 2 or parts[-2] != PYTHON_CACHE_FOLDER or not parts[-1].lower().endswith(".pyc"):
        return None
    name = parts[-1].split(".")[0]
    if not name:
        return None
    try:
        there = stat.S_ISREG(os.lstat(os.path.join(run.root, *parts[:-2], name + ".py")).st_mode)
    except (OSError, ValueError):
        return None
    return name + ".py" if there else None


def _check_programs(run: _Run) -> None:
    """Each program found in a skill or a plugin ("file.executable"): high for a DLL named like a Windows system
    library (SYSTEM_DLL_NAMES) beside a Windows program."""
    def folder(parts: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(part.lower() for part in parts[:-1])  # Windows finds a library without case

    programs: dict[tuple[str, ...], list[str]] = {}
    for parts, form in run.programs:
        if form == "exe":
            programs.setdefault(folder(parts), []).append(parts[-1])
    for parts, form in run.programs:
        if form in COMPILED_FORMS:
            source = _cached_source(run, parts) if form == "pyc" else None
            if source:
                run.add("file.compiled", parts, f"{PROGRAM_FORMS[form]} in a skill or a plugin, kept as the cache of "
                                                f"{printable(source, limit=80)} beside it: Python runs the cache "
                                                "in place of that source when its header matches, so the source "
                                                "you read may not be the code that runs. This check does not read "
                                                "compiled code: delete the __pycache__ folder", level="high")
                continue
            run.add("file.compiled", parts, f"{PROGRAM_FORMS[form]} in a skill or a plugin, which runs when the agent "
                                            "or a script beside it loads it. This check does not read compiled code: "
                                            "find out where it comes from before the agent uses this, or keep only "
                                            "its source")
            continue
        beside = programs.get(folder(parts), []) if form == "dll" else []
        said = f"{PROGRAM_FORMS[form]} in a skill or a plugin, which runs when the agent or a script is told to run it"
        system = bool(beside) and parts[-1].lower() in SYSTEM_DLL_NAMES
        if beside:
            names = ", ".join(printable(name, limit=80) for name in beside[:MAX_NAMES_SHOWN])
            said += f", beside the program {names} in the same folder: a Windows program loads a library of its name "
            said += ("from its own folder before the system's, and this one is named like a Windows system library, "
                     "so it runs inside that program in the system's place (side-loading)" if system else
                     "from its own folder first, so this one runs inside it; most often it is the program's own "
                     "library (python3.dll beside python.exe), and side-loading looks the same")
        run.add("file.executable", parts, f"{said}. This check does not read programs: find out what it is before "
                                          "the agent uses this", level="high" if system else "medium")


# ---- GitHub Copilot CLI's extensions (COPILOT_EXTENSIONS) ---------------------------------------------------

def _extension_folder(parts: tuple[str, ...]) -> tuple[str, ...] | None:
    """The folder of the extension a file below .github/extensions is in (".github/extensions/NAME"), or None for
    a file directly in .github/extensions."""
    lowered = tuple(part.lower() for part in parts)
    wanted = AgentFiles(EXTENSION, COPILOT_EXTENSIONS).parts
    for at in range(len(parts) - len(wanted) - 1):
        if lowered[at:at + len(wanted)] == wanted:
            return parts[:at + len(wanted) + 1]
    return None


def _extension_entries(run: _Run, parts: tuple[str, ...],
                       extensions: dict[tuple[str, ...], tuple[str, ...]]) -> tuple[str, ...]:
    """The entry files (EXTENSION_ENTRIES) in the folder of the extension a file is in; none where it is in no
    extension. Looked for once a folder, in `extensions`."""
    folder = _extension_folder(parts)
    if folder is None:
        return ()
    if folder not in extensions:
        place = os.path.join(run.root, *folder)
        # A folder that cannot be listed, or holds more entries than are looked at, counts as an extension's.
        names = {name: name for name in EXTENSION_ENTRIES}
        try:
            with os.scandir(place) as listing:
                listed = list(itertools.islice(listing, MAX_FILES + 1))
            if len(listed) <= MAX_FILES:
                names = {entry.name.lower(): entry.name for entry in listed}
        except OSError:
            pass
        extensions[folder] = tuple(names[name] for name in EXTENSION_ENTRIES if name in names)
    return extensions[folder]


def _check_extension(run: _Run, parts: tuple[str, ...], path: str,
                     extensions: dict[tuple[str, ...], tuple[str, ...]]) -> bool:
    """A file of a Copilot CLI extension ("copilot.extension"): medium for an entry file, low for another file of
    its folder. Its text is not read; its SHA-256, of its whole content, holds an accept entry to that content.
    False when the file is too large to be read whole (said in not_read)."""
    digest, size = hashlib.sha256(), 0
    try:
        with open(path, "rb") as handle:
            while chunk := handle.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_PROGRAM_BYTES or size > run.program_bytes_left:
                    break
                digest.update(chunk)
    except OSError as exc:
        run.not_read(parts, f"cannot be read: {exc.strerror or type(exc).__name__}")
        return False
    if size > MAX_PROGRAM_BYTES or size > run.program_bytes_left:
        run.not_read(parts, f"a file of a GitHub Copilot CLI extension larger than {MAX_PROGRAM_BYTES} bytes, or past "
                            f"the scan's limit of {MAX_PROGRAM_TOTAL_BYTES} bytes of programs: read it yourself")
        return False
    run.program_bytes_left -= size
    run.scan.files.append((_shown_path(parts), EXTENSION, digest.hexdigest()))
    folder = _extension_folder(parts) or parts[:-1]
    entries = extensions.get(folder, ())
    name = _shown_path(folder)
    said = ("Copilot CLI runs it as a separate Node.js process with your privileges, in every session in this "
            "repository once extensions are switched on (an experimental feature), and from 1.0.124 without a "
            "launch prompt in a project you trust. This check does not read the code: read it before you trust "
            "the folder")
    if len(parts) == len(folder) + 1 and parts[-1] in entries:
        run.add("copilot.extension", parts, f"the entry file of the GitHub Copilot CLI extension {name}: {said}",
                level="medium")
    else:
        shown = ", ".join(printable(entry, limit=40) for entry in entries)
        run.add("copilot.extension", parts, f"a file of the GitHub Copilot CLI extension {name}, whose entry file "
                                            f"({shown}) may load it: {said}", level="low")
    return True


def _note_program(run: _Run, parts: tuple[str, ...], path: str, form: str) -> bool:
    """run.program, but compiled code (COMPILED_FORMS) git ignores is no finding: it stays out of the repository,
    as a __pycache__ folder most often does. Only in a repository whose index was read (in_a_repository): in a
    folder without one the .gitignore came with the files, and whoever wrote them wrote it. Said in RepoScan.ignored_compiled, as _check_chat_log says the logs
    git ignores, and by the same reading of .gitignore and of git's index (_GitIgnore)."""
    if form in COMPILED_FORMS:
        top = _repository_of(run, parts)
        if top not in run.ignores:
            run.ignores[top] = _GitIgnore(os.path.join(run.root, *top))
        ignore = run.ignores[top]
        if ignore.tracked_although_ignored(parts[len(top):]) is None and ignore.in_a_repository():
            run.scan.ignored_compiled_count += 1
            if len(run.scan.ignored_compiled) < MAX_NAMED:
                run.scan.ignored_compiled.append(_shown_path(parts))
            return False
    return run.program(parts, path, form)


# ---- plugins, marketplaces and MCP server manifests ---------------------------------------------------------

# The hosts of PLUGIN_MANIFESTS, in its order. A folder is a plugin's own (_plugin_host) when it holds one of
# those manifests, a Claude Code manifest folder without a marketplace in it (Claude Code "loads a plugin without"
# a manifest: code.claude.com, plugins/components, read on 2026-12-10), or a plugin.json whose "$schema" names
# agent-plugins.org.
PLUGIN_HOSTS = ("Claude Code", "Codex", "Cursor", "GitHub Copilot", "GitHub Copilot", "Gemini CLI", "Qwen Code")
AGENT_PLUGINS = "Agent Plugins"
# Files named like these are manifests only by their content (_by_content): a plugin.json or an mcp.json whose
# "$schema" names agent-plugins.org (Agent Plugins 1.0.0: "$schema" is required), and a server.json whose
# "$schema" names the MCP registry's server.schema.json, or that has a reverse-DNS "name" and "packages" or
# "remotes" (the registry's schema, read on 2026-12-10: github.com/modelcontextprotocol/registry,
# docs/reference/server-json/draft/server.schema.json). Any other file of these names is passed over: a web
# server's server.json is no agent file.
MANIFEST_NAMES = frozenset({"plugin.json", "mcp.json", "server.json"})
MANIFEST_SNIFF_BYTES = 16 * 1024  # the start of such a file that is looked at
MAX_MANIFEST_SNIFFS = 5_000  # such files looked at in one run; past that each is named as not checked
MAX_PLUGIN_PATHS = 100  # entries of one member of a manifest that name files (hooks, mcpServers ...) looked at
MAX_PLUGIN_ENTRIES = 1_000  # entries of one list or map of a plugin, a marketplace or a server.json looked at
_SCHEMA = re.compile(r'"\$schema"\s*:\s*"([^"\\]{1,500})"')
_AGENT_PLUGINS_SCHEMA = "https://agent-plugins.org/schemas/"
_REGISTRY_NAME = re.compile(r"[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+")  # the schema's own pattern for "name"
_REGISTRY_NAME_WRITTEN = re.compile(r'"name"\s*:\s*"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+/[a-zA-Z0-9._-]+"')
_REGISTRY_LISTS = re.compile(r'"(?:packages|remotes)"\s*:\s*\[')
_PLUGIN_MARKERS = frozenset({*(where.split("/")[0] for where in PLUGIN_MANIFESTS), "plugin.json"})
# The parts of a plugin by where they are below its folder, each as its hosts document it (read on 2026-12-10):
# the hook files ("hooks.json or hooks/hooks.json" for GitHub Copilot, hooks/hooks.json for Claude Code, Codex,
# Grok Build and Gemini CLI, com.github.copilot/hooks/hooks.json for VS Code's Agent Plugins), the MCP files
# (.mcp.json for Claude Code and Copilot, mcp.json for Codex, Grok Build and Agent Plugins; with or without the
# "mcpServers" around the servers), and Claude Code's language servers (.lsp.json, a map of servers) and
# monitors (monitors/monitors.json, a list). A hook file holds its hooks under "hooks"; one that does not is in
# a shape this check does not know (Gemini CLI's page does not show the file), and is named as not checked.
PLUGIN_HOOKS = "hooks"
PLUGIN_SERVERS = "servers"
PLUGIN_LANGUAGE_SERVERS = "language servers"
PLUGIN_MONITORS = "monitors"
# Claude Code: "Files in bin/ at the plugin root are on the PATH of the Bash tool's shell while the plugin is
# enabled, so Claude can run them as bare commands" (plugins/components).
PLUGIN_BIN = "bin"
PLUGIN_PARTS = (
    (("hooks", "hooks.json"), PLUGIN_HOOKS), (("hooks.json",), PLUGIN_HOOKS),
    (("com.github.copilot", "hooks", "hooks.json"), PLUGIN_HOOKS),
    (("mcp.json",), PLUGIN_SERVERS), ((".mcp.json",), PLUGIN_SERVERS),
    ((".lsp.json",), PLUGIN_LANGUAGE_SERVERS), (("monitors", "monitors.json"), PLUGIN_MONITORS),
)
PART_KINDS = {PLUGIN_HOOKS: HOOKS, PLUGIN_SERVERS: MCP, PLUGIN_LANGUAGE_SERVERS: PLUGIN, PLUGIN_MONITORS: PLUGIN,
              PLUGIN_BIN: PLUGIN}
_READ_BEFORE = "read before"  # _plugin_kind's answer for a part of a plugin a manifest had read already
# A hook file's members: its hooks, and a mod's JavaScript modules, which run inside Claude Code ("list a module
# file under a modules key in the same hooks/hooks.json. A plugin with one is a mod", plugins/components).
HOOK_FILE_MEMBERS = frozenset({"hooks", "description", "modules"})
# Members of a manifest that name files of the plugin this check does not read here: only where they lead.
PLUGIN_PATH_MEMBERS = ("commands", "agents", "skills", "outputStyles", "workflows", "contextFileName")
BUNDLE_ENDINGS = (".mcpb", ".dxt")  # an MCP server packed as a bundle (code.claude.com, plugins/components)
_COMMIT = re.compile(r"[0-9a-f]{40}")  # a full commit id, as Claude Code's "sha" is written
_UNENCRYPTED_SCHEMES = frozenset({"http", "git"})
# The registries the MCP registry accepts for each package type ("registryBaseUrl"; its package-types page,
# read on 2026-12-10: npm, PyPI, NuGet and crates.io, each one address only). Another one is said (low), one
# over plain http is a finding of its own (medium).
REGISTRY_BASES = {"npm": "https://registry.npmjs.org", "pypi": "https://pypi.org",
                  "nuget": "https://api.nuget.org/v3/index.json", "cargo": "https://crates.io"}
MCPB = "mcpb"  # a bundle the package's "identifier" downloads: "fileSha256" is required for it (the schema)


def _holds_a_plugin(run: _Run, parts: tuple[str, ...], names: set[str]) -> bool:
    """Whether a folder is a plugin's own (_plugin_host), for _Run.files: only a folder that holds a name that can
    make it one is looked at further."""
    return bool(names & _PLUGIN_MARKERS) and _plugin_host(run, parts) is not None


def _plugin_host(run: _Run, folder: tuple[str, ...]) -> str | None:
    """The host whose plugin or extension a folder is (PLUGIN_HOSTS, AGENT_PLUGINS), told by what it holds; None
    for a folder that is no plugin's. Told once for each folder."""
    if folder in run.plugin_hosts:
        return run.plugin_hosts[folder]
    where = os.path.join(run.root, *folder)
    host = None
    for manifest, named in zip(PLUGIN_MANIFESTS, PLUGIN_HOSTS):
        if os.path.isfile(os.path.join(where, *manifest.split("/"))):
            host = named
            break
    else:
        manifests = os.path.join(where, PLUGIN_MANIFEST_FOLDER)
        portable = os.path.join(where, "plugin.json")
        if os.path.isdir(manifests) and not os.path.lexists(os.path.join(manifests, "marketplace.json")):
            host = PLUGIN_HOSTS[0]
        elif os.path.isfile(portable) and _by_content(run, folder + ("plugin.json",), portable, quiet=True) == PLUGIN:
            host = AGENT_PLUGINS
    run.plugin_hosts[folder] = host
    return host


def _by_content(run: _Run, parts: tuple[str, ...], path: str, quiet: bool = False) -> str | None:
    """PLUGIN, MCP or SERVER_MANIFEST for a file of MANIFEST_NAMES, by the start of its content; None for one that
    is none of them. One that cannot be looked at may be one: it is named as not checked, unless `quiet`."""
    if run.manifest_sniffs_left <= 0:
        if not quiet:
            run.not_read(parts, f"named like a plugin's or an MCP server's manifest, and the scan had looked at its "
                                f"limit of {MAX_MANIFEST_SNIFFS} such files before this one")
        return None
    try:
        with open(path, "rb") as handle:
            start = handle.read(MANIFEST_SNIFF_BYTES)
    except OSError as exc:
        if not quiet:
            run.not_read(parts, f"named like a plugin's or an MCP server's manifest, and cannot be read: "
                                f"{exc.strerror or type(exc).__name__}")
        return None
    run.manifest_sniffs_left -= 1
    text = start.decode("utf-8", "replace")
    found = _SCHEMA.search(text)
    schema = found.group(1) if found else ""
    if parts[-1].lower() == "server.json":
        registry = "modelcontextprotocol" in schema and schema.endswith("server.schema.json")
        shaped = _REGISTRY_NAME_WRITTEN.search(text) is not None and _REGISTRY_LISTS.search(text) is not None
        return SERVER_MANIFEST if registry or shaped else None
    if not schema.startswith(_AGENT_PLUGINS_SCHEMA):
        return None
    return PLUGIN if parts[-1].lower() == "plugin.json" else MCP


def _plugin_part(run: _Run, parts: tuple[str, ...]) -> tuple[str, tuple[str, ...]] | None:
    """(which part, the plugin's folder) of a file that is a part of a plugin by where it is (PLUGIN_PARTS, and the
    bin folder of a Claude Code plugin); None for any other file."""
    lowered = tuple(part.lower() for part in parts)
    for ending, part in PLUGIN_PARTS:
        if len(parts) >= len(ending) and lowered[-len(ending):] == ending:
            root = parts[:len(parts) - len(ending)]
            if _plugin_host(run, root) is not None:
                return part, root
    if len(parts) >= 2 and lowered[-2] == PLUGIN_BIN and _plugin_host(run, parts[:-2]) == PLUGIN_HOSTS[0]:
        return PLUGIN_BIN, parts[:-2]
    return None


def _plugin_kind(run: _Run, parts: tuple[str, ...], path: str, kind: str | None,
                 in_plugin: bool) -> tuple[str | None, str | None]:
    """(kind, part) of a file of a plugin, or one named like a manifest (MANIFEST_NAMES).

    A part of a plugin (PLUGIN_PARTS) gets the kind it is read as (PART_KINDS) and its part, or _READ_BEFORE
    when a manifest had it read already; a file of the bin folder keeps its kind (and is noted for
    _check_plugin_bins). A file named like a manifest gets the kind its content tells (_by_content), else None,
    or OTHER for one the templates protect, which stays a file this scan does not read. Any other keeps its kind.
    """
    found = _plugin_part(run, parts) if in_plugin else None
    if found is not None and found[0] == PLUGIN_BIN:
        run.plugin_bins.append(parts)
        return kind, (PLUGIN_BIN if kind is None else None)
    if found is None and kind in (CANDIDATE, OTHER) and parts[-1].lower() in MANIFEST_NAMES:
        told = _by_content(run, parts, path, quiet=kind == OTHER)
        if told is None:
            return (None if kind == CANDIDATE else OTHER), None
        if told != MCP:
            return told, None
        found = (PLUGIN_SERVERS, parts[:-1])
    if found is None:
        return (None if kind == CANDIDATE else kind), None
    if not _first_part_read(run, path):
        return _READ_BEFORE, None
    return PART_KINDS[found[0]], found[0]


def _first_part_read(run: _Run, path: str) -> bool:
    """Whether a part of a plugin is met for the first time (by its real path): a manifest can name the file the
    walk reads as a part anyway, and each is read once."""
    try:
        real = os.path.normcase(_real_path(path))
    except (OSError, ValueError):
        return True
    if real in run.plugin_files:
        return False
    run.plugin_files.add(real)
    return True


def _json_list(run: _Run, parts: tuple[str, ...], data: bytes) -> tuple[list[Any], str] | None:
    """A file's JSON list and its text, as _json_object reads an object; None (after saying why in not_read)."""
    try:
        text = data.decode("utf-8-sig")
        document = jsonutil.loads(text)
    except UnicodeDecodeError:
        run.not_read(parts, "not UTF-8 text, so it was not checked")
        return None
    except (ValueError, RecursionError):
        run.not_read(parts, "not strict JSON (comments, trailing commas or repeated keys), so it was not checked")
        return None
    if not isinstance(document, list):
        run.not_read(parts, "not a JSON list at the top, as a monitors file is, so it was not checked")
        return None
    return document, text


def _check_plugin_part(run: _Run, parts: tuple[str, ...], data: bytes, part: str) -> None:
    """A part of a plugin (PLUGIN_PARTS), or a file its manifest names for one, read as what it holds. A file of
    the bin folder is not read here (_check_plugin_bins)."""
    if part == PLUGIN_BIN:
        return
    if part == PLUGIN_MONITORS:
        listed = _json_list(run, parts, data)
        if listed is not None:
            _check_monitors(run, parts, listed[0], listed[1], {})
        return
    read = _json_object(run, parts, data)
    if read is None:
        return
    document, text = read
    if part == PLUGIN_HOOKS:
        if "hooks" not in document and "modules" not in document:
            run.not_read(parts, "a hook file of a plugin without \"hooks\": its shape is not known to this check, so "
                                "it was not checked")
            return
        _check_plugin_hooks(run, parts, {key: document[key] for key in ("hooks", "modules") if key in document},
                            text, {})
    elif part == PLUGIN_SERVERS:
        _check_plugin_server_file(run, parts, document, text)
    else:
        _check_language_servers(run, parts, {name: entry for name, entry in document.items() if name != "$schema"},
                                text, {})


def _manifest_root(parts: tuple[str, ...]) -> tuple[str, ...]:
    """The folder of the plugin a manifest of PLUGIN_MANIFESTS (or an Agent Plugins plugin.json) is of."""
    lowered = tuple(part.lower() for part in parts)
    if lowered[-3:] == (".github", "plugin", "plugin.json"):
        return parts[:-3]
    if len(parts) >= 2 and lowered[-2] in (".claude-plugin", ".codex-plugin", ".cursor-plugin", ".plugin"):
        return parts[:-2]
    return parts[:-1]


def _check_plugin_manifest(run: _Run, parts: tuple[str, ...], data: bytes) -> int:
    """A plugin's or an extension's manifest: what its members run (_check_plugin_members), and Codex's hooks
    under "extensions" / "com.openai". The number of further files it names that were read."""
    read = _json_object(run, parts, data)
    if read is None:
        return 0
    document, text = read
    taken: dict[str, int] = {}
    root = _manifest_root(parts)
    count = _check_plugin_members(run, parts, document, text, taken, root)
    extensions = document.get("extensions")
    vendor = extensions.get("com.openai") if isinstance(extensions, dict) else None
    if isinstance(vendor, dict) and "hooks" in vendor:
        count += _check_plugin_member(run, parts, "extensions.com.openai.hooks", vendor["hooks"], text, taken, root,
                                      PLUGIN_HOOKS)
    return count


def _check_plugin_members(run: _Run, parts: tuple[str, ...], members: dict[str, Any], text: str,
                          taken: dict[str, int], root: tuple[str, ...] | None) -> int:
    """The members of a manifest, or of a marketplace's entry for a plugin, that run programs: hooks, MCP servers,
    language servers, monitors, and commands that may use tools without asking; and where the members that name
    files lead (plugin.path-escape). A file such a member names is read as its part where `root` (the plugin's
    folder) is known; a marketplace's entry gives none. The number of files read."""
    count = 0
    experimental = members.get("experimental")
    for key, value, part in (
            ("hooks", members.get("hooks"), PLUGIN_HOOKS), ("mcpServers", members.get("mcpServers"), PLUGIN_SERVERS),
            ("lspServers", members.get("lspServers"), PLUGIN_LANGUAGE_SERVERS),
            ("monitors", members.get("monitors"), PLUGIN_MONITORS),
            ("experimental.monitors", experimental.get("monitors") if isinstance(experimental, dict) else None,
             PLUGIN_MONITORS)):
        if value is not None:
            count += _check_plugin_member(run, parts, key, value, text, taken, root, part)
    commands = members.get("commands")
    if isinstance(commands, dict):
        _check_plugin_commands(run, parts, commands, text, taken)
    for key in PLUGIN_PATH_MEMBERS:
        _check_plugin_paths(run, parts, key, members.get(key), text, taken)
    if isinstance(experimental, dict):
        _check_plugin_paths(run, parts, "experimental.themes", experimental.get("themes"), text, taken)
    return count


def _check_plugin_member(run: _Run, parts: tuple[str, ...], key: str, value: Any, text: str, taken: dict[str, int],
                         root: tuple[str, ...] | None, part: str) -> int:
    """One member of a manifest that holds a part of the plugin inline, names a file of it, or lists either. A
    value in another form is not guessed at: the file is named as not checked. The number of files read."""
    items = [value] if part == PLUGIN_MONITORS or not isinstance(value, list) else value
    count = 0
    for item in items[:MAX_PLUGIN_PATHS]:
        if isinstance(item, str) and part == PLUGIN_SERVERS and item.lower().endswith(BUNDLE_ENDINGS):
            _check_bundle(run, parts, item, text, taken)
        elif isinstance(item, str):
            count += _read_plugin_file(run, parts, key, item, text, taken, root, part)
        elif part == PLUGIN_MONITORS and isinstance(item, list):
            _check_monitors(run, parts, item, text, taken)
        elif part == PLUGIN_HOOKS and isinstance(item, dict):
            unwrapped = "hooks" in item and set(item) <= HOOK_FILE_MEMBERS
            _check_plugin_hooks(run, parts, item if unwrapped else {"hooks": item}, text, taken)
        elif part == PLUGIN_SERVERS and isinstance(item, dict):
            _check_plugin_servers(run, parts, item, text, key)
        elif part == PLUGIN_LANGUAGE_SERVERS and isinstance(item, dict):
            _check_language_servers(run, parts, item, text, taken)
        else:
            run.not_read(parts, f"its \"{key}\" holds a value in a form this check does not know, so what it runs was "
                                "not checked")
    if len(items) > MAX_PLUGIN_PATHS:
        run.not_read(parts, f"its \"{key}\" lists more than {MAX_PLUGIN_PATHS} entries, so only the first "
                            f"{MAX_PLUGIN_PATHS} were checked")
    return count


def _leads_out(path: str) -> str:
    """Why a path a plugin names for one of its files leads out of the plugin's folder; "" when it does not."""
    if "://" in path:
        return "a web address"
    if "\\" in path:
        return "a backslash, which Windows reads as a folder separator"
    if _full_path(path):
        return "a full path"
    if ".." in path.split("/"):
        return "\"..\""
    return ""


def _check_escape(run: _Run, parts: tuple[str, ...], what: str, path: str, text: str, taken: dict[str, int]) -> bool:
    """plugin.path-escape for a path of a plugin's that leads out of its folder (_leads_out); whether it does."""
    why = _leads_out(path)
    if why:
        run.add("plugin.path-escape", parts, f"{what} is the path {_piece(path, 200)!r}, which can lead out of "
                                             f"the plugin's folder ({why}): a host that follows it reads a file the "
                                             "plugin does not hold (Claude Code's own validation reports such a path "
                                             "as an error). Not followed: find out where it leads",
                _line_in(text, path, taken))
    return bool(why)


def _check_plugin_paths(run: _Run, parts: tuple[str, ...], key: str, value: Any, text: str,
                        taken: dict[str, int]) -> None:
    """Where a member that names files of the plugin leads (PLUGIN_PATH_MEMBERS); the files are not read here."""
    for item in (value if isinstance(value, list) else [value])[:MAX_PLUGIN_PATHS]:
        if isinstance(item, str):
            _check_escape(run, parts, f"its \"{key}\"", item, text, taken)


def _read_plugin_file(run: _Run, parts: tuple[str, ...], key: str, path: str, text: str, taken: dict[str, int],
                      root: tuple[str, ...] | None, part: str) -> int:
    """A file a manifest's member names for a part of the plugin, read as that part; 1 when it was read.

    A path that leads out of the plugin's folder is reported and not followed, and so is one that leads out of
    it through a link. A file that is not there is passed over: no host finds it either. One named through a
    variable is named as not checked."""
    if _check_escape(run, parts, f"its \"{key}\"", path, text, taken) or root is None:
        return 0
    if "$" in path:
        run.not_read(parts, f"its \"{key}\" names a file through a variable ({_piece(path, 200)}), which this check "
                            "does not follow, so that file was not checked")
        return 0
    names = tuple(name for name in path.split("/") if name not in ("", "."))
    target = root + names
    where = os.path.join(run.root, *target)
    if not names or not os.path.lexists(where):
        return 0
    try:
        real = _real_path(where)
    except (OSError, ValueError):
        real = ""
    folder = os.path.realpath(os.path.join(run.root, *root))
    if not real or not clients.inside_folder(real, run.real_root) or not clients.inside_folder(real, folder):
        run.add("plugin.path-escape", parts, f"its \"{key}\" is the path {_piece(path, 200)!r}, which leads out of "
                                             "the plugin's folder through a link: a host that follows it reads a file "
                                             "the plugin does not hold. Not followed: find out where it leads",
                _line_in(text, path, taken))
        return 0
    if not os.path.isfile(real):
        run.not_read(target, f"named by the plugin's \"{key}\", and not a plain file, so it was not checked")
        return 0
    if not _first_part_read(run, real):
        return 0
    data = run.read(target, real, sniff=False)
    if data is None:
        return 0
    run.scan.files.append((_shown_path(target), PART_KINDS[part], hashlib.sha256(data).hexdigest()))
    _check_plugin_part(run, target, data, part)
    return 1


def _check_plugin_hooks(run: _Run, parts: tuple[str, ...], hooks: dict[str, Any], text: str,
                        taken: dict[str, int]) -> None:
    """A plugin's hooks, in the shape of a hook file ({"hooks": events, "modules": [...]}): each command through
    the hook checks (_check_hook_entries), and a mod's modules, which run inside the host and are not read."""
    if _set(hooks.get("modules")):
        run.add("plugin.runs-program", parts, "the plugin lists JavaScript modules (\"modules\") that run inside the "
                                              "agent's host as hooks, with the user's rights. This check does not "
                                              "read them: read them yourself", _line_in(text, "modules", taken))
    if "hooks" in hooks:
        _check_hook_entries(run, parts, text, taken, hooks["hooks"])


def _check_plugin_server_file(run: _Run, parts: tuple[str, ...], document: dict[str, Any], text: str) -> None:
    """A plugin's MCP file: its servers under "mcpServers", or at its top level (where a member that is no object,
    a "$schema", is none). Servers in both places are not guessed at."""
    servers, key = document.get("mcpServers"), "mcpServers"
    if servers is None:
        servers, key = {name: entry for name, entry in document.items() if isinstance(entry, dict)}, None
    elif any(isinstance(entry, dict) for name, entry in document.items() if name != "mcpServers"):
        run.not_read(parts, "it holds servers both under \"mcpServers\" and at its top level, and which of them a "
                            "host starts is not documented, so it was not checked")
        return
    if not isinstance(servers, dict):
        run.not_read(parts, "its \"mcpServers\" is not an object, so it was not checked")
        return
    _check_plugin_servers(run, parts, servers, text, key)


def _check_plugin_servers(run: _Run, parts: tuple[str, ...], servers: dict[str, Any], text: str,
                          key: str | None) -> None:
    """A plugin's MCP servers: each entry as one of an MCP configuration (_check_servers), and each that starts a
    program ("plugin.server"), as a hook that runs one is reported."""
    _check_servers(run, parts, servers, text, key)
    taken: dict[str, int] = {}
    for name, entry in itertools.islice(servers.items(), MAX_SERVERS):
        line = _line_in(text, str(name), taken)
        words = wrapping.command_line(entry) if wrapping.kind_of(entry) == "stdio" else None
        if words:
            run.add("plugin.server", parts, f"the plugin starts the MCP server '{printable(str(name), limit=60)}' when "
                                            "it is enabled, a program that runs with the user's rights: "
                                            f"{_piece(shell_line(words, 'linux'), MAX_SHOWN_COMMAND_CHARS)}", line)


def _check_bundle(run: _Run, parts: tuple[str, ...], path: str, text: str, taken: dict[str, int]) -> None:
    """An MCP server a plugin starts from a bundle (BUNDLE_ENDINGS): one it downloads ("plugin.bundle-url"), or one
    it holds, which is not read ("plugin.server")."""
    if "://" in path:
        plain = path.strip().lower().startswith("http://")
        run.add("plugin.bundle-url", parts, f"the plugin starts an MCP server from a bundle it downloads from "
                                            f"{_piece(path, 200)}{' over plain http' if plain else ''}: what runs is "
                                            "whatever that address serves when the plugin loads, which this check "
                                            "cannot read. Read the bundle yourself, or ship it in the plugin",
                _line_in(text, path, taken))
    elif not _check_escape(run, parts, "its \"mcpServers\"", path, text, taken):
        run.add("plugin.server", parts, f"the plugin starts an MCP server from the bundle {_piece(path, 200)}, an "
                                        "archive whose program this check does not read: read it yourself",
                _line_in(text, path, taken))


def _check_language_servers(run: _Run, parts: tuple[str, ...], servers: dict[str, Any], text: str,
                            taken: dict[str, int]) -> None:
    """A plugin's language servers ({name: {"command", "args", ...}}): each program it starts, through the command
    reader. A server without a command this check can read is not guessed at."""
    for name, entry in itertools.islice(servers.items(), MAX_PLUGIN_ENTRIES):
        shown = printable(str(name), limit=60)
        line = _line_in(text, str(name), taken)
        words = wrapping.command_line(entry)
        if words is None:
            run.not_read(parts, f"the language server '{shown}' has no \"command\" and \"args\" this check can read, "
                                "so it was not checked")
            continue
        command = shell_line(words, "linux")
        run.add("plugin.runs-program", parts, f"the plugin starts the language server '{shown}', a program that runs "
                                              f"with the user's rights: {_shown_command(command)}", line)
        _check_command(run, parts, command, "bash", line)
    if len(servers) > MAX_PLUGIN_ENTRIES:
        run.not_read(parts, f"it holds more than {MAX_PLUGIN_ENTRIES} language servers, so only the first "
                            f"{MAX_PLUGIN_ENTRIES} were checked")


def _check_monitors(run: _Run, parts: tuple[str, ...], monitors: list[Any], text: str, taken: dict[str, int]) -> None:
    """A plugin's monitors ([{"name", "command", ...}]): each shell command, which runs in the background for the
    whole session, through the command reader."""
    for monitor in monitors[:MAX_PLUGIN_ENTRIES]:
        command = monitor.get("command") if isinstance(monitor, dict) else None
        if not isinstance(command, str) or not command.strip():
            run.not_read(parts, "a monitor of the plugin has no \"command\" this check can read, so it was not checked")
            continue
        name = monitor.get("name")
        named = f" '{printable(name, limit=60)}'" if isinstance(name, str) else ""
        line = _line_in(text, command, taken)
        run.add("plugin.runs-program", parts, f"the plugin runs the monitor{named} in the background for the whole "
                                              f"session, a shell command with the user's rights: "
                                              f"{_shown_command(command)}", line)
        _check_command(run, parts, command, "bash", line)
    if len(monitors) > MAX_PLUGIN_ENTRIES:
        run.not_read(parts, f"it holds more than {MAX_PLUGIN_ENTRIES} monitors, so only the first "
                            f"{MAX_PLUGIN_ENTRIES} were checked")


def _check_plugin_commands(run: _Run, parts: tuple[str, ...], commands_map: dict[str, Any], text: str,
                           taken: dict[str, int]) -> None:
    """A manifest's "commands" written as a map: each command that may use tools without asking ("allowedTools":
    "Tools the command may use without prompting", plugins-reference), and where a "source" leads."""
    for name, entry in itertools.islice(commands_map.items(), MAX_PLUGIN_ENTRIES):
        if not isinstance(entry, dict):
            run.not_read(parts, f"its command '{printable(str(name), limit=60)}' is not an object, so it was not "
                                "checked")
            continue
        tools = entry.get("allowedTools")
        if _set(tools):
            listed = tools if isinstance(tools, list) else [tools]
            names = ", ".join(printable(str(tool), limit=80) for tool in listed[:MAX_NAMES_SHOWN])
            more = f" and {len(listed) - MAX_NAMES_SHOWN} more" if len(listed) > MAX_NAMES_SHOWN else ""
            run.add("plugin.runs-program", parts, f"the plugin's command '{printable(str(name), limit=60)}' may use "
                                                  f"these tools without asking: {names}{more}",
                    _line_in(text, "allowedTools", taken))
        if isinstance(entry.get("source"), str):
            _check_escape(run, parts, f"its command '{printable(str(name), limit=60)}'", entry["source"], text, taken)
    if len(commands_map) > MAX_PLUGIN_ENTRIES:
        run.not_read(parts, f"its \"commands\" holds more than {MAX_PLUGIN_ENTRIES} commands, so only the first "
                            f"{MAX_PLUGIN_ENTRIES} were checked")


def _check_plugin_bins(run: _Run) -> None:
    """Each file of a Claude Code plugin's bin folder that was read (as a program, or for its SHA-256): the
    plugin puts it on the PATH of the agent's shell ("plugin.runs-program")."""
    read = {file for file, _, _ in run.scan.files}
    for parts in run.plugin_bins:
        if _shown_path(parts) in read:
            run.add("plugin.runs-program", parts, "the plugin puts this file on the PATH of the agent's shell while it "
                                                  "is enabled (its bin folder), so the agent runs it by its name "
                                                  "alone. This check does not read what it does: read it yourself")


def _unencrypted(address: str) -> bool:
    """Whether a web or git address is reached without encryption (http, git) at another machine than this one."""
    try:
        split = urlsplit(address.strip())
        host = (split.hostname or "").lower()
    except ValueError:
        return False
    return split.scheme.lower() in _UNENCRYPTED_SCHEMES and host not in launch._THIS_MACHINE


def _check_marketplace(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """A marketplace: where each plugin comes from (_check_plugin_source), a command that makes its download
    headers ("headersHelper"), and what an entry runs itself (an entry may hold any member of a manifest)."""
    read = _json_object(run, parts, data)
    if read is None:
        return
    document, text = read
    plugins = document.get("plugins")
    if not isinstance(plugins, list):
        run.not_read(parts, "a marketplace without a \"plugins\" list: its shape is not known to this check, so it was "
                            "not checked")
        return
    taken: dict[str, int] = {}
    metadata = document.get("metadata")
    if isinstance(metadata, dict) and isinstance(metadata.get("pluginRoot"), str):
        _check_escape(run, parts, "its \"metadata.pluginRoot\"", metadata["pluginRoot"], text, taken)
    for entry in plugins[:MAX_PLUGIN_ENTRIES]:
        if not isinstance(entry, dict):
            run.not_read(parts, "an entry of its \"plugins\" is not an object, so it was not checked")
            continue
        name = entry.get("name")
        plugin = f"the plugin '{printable(name, limit=60)}'" if isinstance(name, str) else "a plugin"
        line = _line_in(text, name, taken) if isinstance(name, str) else None
        _check_plugin_source(run, parts, plugin, entry.get("source"), text, taken, line)
        helper = entry.get("headersHelper")
        if isinstance(helper, str) and helper.strip():
            at = _line_in(text, helper, taken) or line
            run.add("marketplace.runs-program", parts, f"{plugin} has a command run on the user's machine to make its "
                                                       "download headers (\"headersHelper\"): "
                                                       f"{_shown_command(helper)}", at)
            _check_command(run, parts, helper, "bash", at)
        elif helper is not None:
            run.not_read(parts, f"{plugin} has a \"headersHelper\" in a form this check does not know, so the program "
                                "it runs was not checked")
        _check_plugin_members(run, parts, entry, text, taken, None)
    if len(plugins) > MAX_PLUGIN_ENTRIES:
        run.not_read(parts, f"it lists more than {MAX_PLUGIN_ENTRIES} plugins, so only the first "
                            f"{MAX_PLUGIN_ENTRIES} were checked")


def _check_plugin_source(run: _Run, parts: tuple[str, ...], plugin: str, source: Any, text: str,
                         taken: dict[str, int], line: int | None) -> None:
    """Where a marketplace fetches a plugin from, by the source types Claude Code's, Copilot's and Codex's
    marketplace pages give (read on 2026-12-10): a path in the marketplace's own repository, a git repository
    ("github", "url", "git-subdir": pinned by "sha"; a "ref" spelled like a full commit id is no pin, as a branch
    or a tag of that name is taken before the commit: Claude Code before 2.1.179 installed such a branch,
    GHSA-pq7j-f95f-qfcv, 2026-10-09), an npm package (pinned
    by an exact "version"), an "archive" (pinned by "sha256": "Claude Code refuses a download that doesn't
    match"), a "command" run on the user's machine, and Codex's "local" path. Any other is not guessed at."""
    if isinstance(source, str):
        _check_escape(run, parts, f"the source of {plugin}", source, text, taken)
        return
    kind = source.get("source") if isinstance(source, dict) else None
    if not isinstance(source, dict) or not isinstance(kind, str):
        run.not_read(parts, f"{plugin} has a \"source\" in a form this check does not know, so where it comes from "
                            "was not checked")
        return
    if kind in ("github", "url", "git-subdir"):
        address = source.get("url") if kind != "github" else source.get("repo")
        shown = _piece(address, 200) if isinstance(address, str) else "a repository this check cannot read"
        if kind != "github" and isinstance(address, str) and _unencrypted(address):
            run.add("marketplace.plain-http", parts, f"{plugin} is fetched from {shown} over a connection without "
                                                     "encryption: whoever stands between this machine and that host "
                                                     "can hand over another plugin", line)
        reference = source.get("ref")
        pinned = isinstance(source.get("sha"), str) and _COMMIT.fullmatch(source["sha"])
        if not pinned and isinstance(reference, str) and _COMMIT.fullmatch(reference):
            run.add("marketplace.unpinned", parts, f"{plugin} is fetched from {shown} by a \"ref\" spelled like a "
                                                   "commit: a branch or a tag of that name is taken before the "
                                                   "commit, so whoever can push one decides what is installed "
                                                   "(Claude Code before 2.1.179). Put the commit in \"sha\"", line,
                    "low")
        elif not pinned:
            run.add("marketplace.unpinned", parts, f"{plugin} is fetched from {shown} without a commit (\"sha\", the "
                                                   "full commit id): whatever the repository holds when it is "
                                                   "installed or updated is what runs. Pin it to the commit you "
                                                   "reviewed", line)
    elif kind == "npm":
        _check_npm_source(run, parts, plugin, source, line)
    elif kind == "archive":
        address = source.get("url")
        if isinstance(address, str) and _unencrypted(address):
            run.add("marketplace.plain-http", parts, f"{plugin} is downloaded from {_piece(address, 200)} over plain "
                                                     "http: whoever stands between this machine and that host can "
                                                     "hand over another plugin", line)
        digest = source.get("sha256")
        if not (isinstance(digest, str) and _SHA256.fullmatch(digest.lower())):
            run.add("marketplace.unpinned", parts, f"{plugin} is downloaded as an archive without \"sha256\", so a "
                                                   "changed download is installed as well. Pin it to the hash of the "
                                                   "archive you reviewed", line)
    elif kind == "command":
        command = source.get("command")
        if isinstance(command, list) and command and all(isinstance(word, str) for word in command):
            command = shell_line(command, "linux")
        if isinstance(command, str) and command.strip():
            at = _line_in(text, command, taken) or line
            run.add("marketplace.runs-program", parts, f"{plugin} is fetched by a command run on the user's machine "
                                                       "when it is installed or updated: "
                                                       f"{_shown_command(command)}", at)
            _check_command(run, parts, command, "bash", at)
        else:
            run.not_read(parts, f"{plugin} is fetched by a command in a form this check does not know, so the "
                                "program it runs was not checked")
    elif kind == "local":
        if isinstance(source.get("path"), str):
            _check_escape(run, parts, f"the source of {plugin}", source["path"], text, taken)
    else:
        run.not_read(parts, f"{plugin} has a source of the type {printable(kind, limit=40)!r}, which this check does "
                            "not know, so where it comes from was not checked")


def _check_npm_source(run: _Run, parts: tuple[str, ...], plugin: str, source: dict[str, Any],
                      line: int | None) -> None:
    """A plugin a marketplace fetches as an npm package: its version ("a version, a semver range, or a dist-tag",
    the latest release when there is none) and its registry."""
    package = source.get("package")
    shown = _piece(package, 120) if isinstance(package, str) else "a package this check cannot read"
    version = source.get("version")
    if not (isinstance(version, str) and launch._EXACT_VERSION.fullmatch(version)):
        said = (f"the version {printable(version, limit=60)!r}" if isinstance(version, str) else
                "no version (the latest release)")
        run.add("marketplace.unpinned", parts, f"{plugin} is the npm package {shown} with {said}, not an exact "
                                               "version: a later release is installed without review. Pin it to the "
                                               "version you reviewed", line)
    registry = source.get("registry")
    if registry is None:
        return
    for plain, address in launch._addresses(registry):
        if plain:
            run.add("marketplace.plain-http", parts, f"{plugin} is fetched from the npm registry {address} over plain "
                                                     "http: whoever stands between this machine and that host can "
                                                     "hand over another package", line)
        else:
            run.registry(parts, f"{plugin}: the npm package is fetched from {address}, not the public registry")


def _check_server_manifest(run: _Run, parts: tuple[str, ...], data: bytes) -> None:
    """An MCP server's manifest for the MCP registry (server.json), when it has the registry schema's shape: what
    each package would be started with (_check_registry_package), and each remote reached over plain http. The
    registry signs nothing a client could check later; this reads the file, nothing else."""
    read = _json_object(run, parts, data)
    if read is None:
        return
    document, text = read
    name = document.get("name")
    packages, remotes = document.get("packages", []), document.get("remotes", [])
    if not (isinstance(name, str) and _REGISTRY_NAME.fullmatch(name) and isinstance(document.get("description"), str)
            and isinstance(document.get("version"), str) and isinstance(packages, list)
            and isinstance(remotes, list)):
        run.not_read(parts, "named like an MCP server's registry manifest, and not in the shape of the registry's "
                            "schema (\"name\", \"description\", \"version\", lists of \"packages\" and "
                            "\"remotes\"), so it was not checked")
        return
    taken: dict[str, int] = {}
    for package in packages[:MAX_PLUGIN_ENTRIES]:
        _check_registry_package(run, parts, package, text, taken)
    for remote in remotes[:MAX_PLUGIN_ENTRIES]:
        address = remote.get("url") if isinstance(remote, dict) else None
        if not isinstance(address, str):
            run.not_read(parts, "a remote of its \"remotes\" has no \"url\" this check can read, so it was not checked")
        elif _unencrypted(address):
            run.add("server.plain-http", parts, f"the remote server {_piece(address, 200)} is reached over plain "
                                                "http: whoever stands between the client and that host reads and "
                                                "changes what the agent sends and gets", _line_in(text, address, taken))
    if len(packages) > MAX_PLUGIN_ENTRIES or len(remotes) > MAX_PLUGIN_ENTRIES:
        run.not_read(parts, f"it lists more than {MAX_PLUGIN_ENTRIES} packages or remotes, so only the first "
                            f"{MAX_PLUGIN_ENTRIES} of each were checked")


def _registry_words(arguments: Any) -> list[str]:
    """The words of a package's "runtimeArguments" or "packageArguments" (a positional argument's "value" or
    "default", a named one's "name" and its value), as far as they are text."""
    words: list[str] = []
    for argument in (arguments if isinstance(arguments, list) else [])[:MAX_PLUGIN_ENTRIES]:
        if not isinstance(argument, dict):
            continue
        value = argument.get("value", argument.get("default"))
        if argument.get("type") == "named" and isinstance(argument.get("name"), str):
            words.append(argument["name"] + (f"={value}" if isinstance(value, str) else ""))
        elif isinstance(value, str):
            words.append(value)
    return words


def _check_registry_package(run: _Run, parts: tuple[str, ...], package: Any, text: str,
                            taken: dict[str, int]) -> None:
    """One package of a server.json: a version that is not exact, a registry other than the one the MCP registry
    allows for its type or over plain http, an MCPB bundle without its SHA-256 or over plain http, and what the
    defaults of its environment variables and its arguments would start it with (launch.loading_env,
    registries_of, sandbox_off), as for a server entry of an MCP configuration."""
    if not isinstance(package, dict) or not isinstance(package.get("registryType"), str) or not isinstance(
            package.get("identifier"), str):
        run.not_read(parts, "a package of its \"packages\" has no \"registryType\" and \"identifier\" this check can "
                            "read, so it was not checked")
        return
    kind, identifier = package["registryType"].lower(), package["identifier"]
    shown = f"package {_piece(identifier, 120)!r} ({printable(package['registryType'], limit=20)})"
    line = _line_in(text, identifier, taken)
    before = len(run.scan.findings)
    version = package.get("version")
    if kind in REGISTRY_BASES and not (isinstance(version, str) and launch._EXACT_VERSION.fullmatch(version)):
        said = f"the version {printable(version, limit=60)!r}" if isinstance(version, str) else "no version"
        run.add("mcp.unpinned-package", parts, f"the {shown} is given with {said}, not an exact one, which the "
                                               "registry's schema asks for: a later release would run without review",
                line)
    base = package.get("registryBaseUrl")
    if isinstance(base, str) and _unencrypted(base):
        run.add("mcp.other-registry", parts, f"the {shown} is fetched from {_piece(base, 200)} over plain http: "
                                             "whoever stands between this machine and that address can hand over "
                                             "another package under the same name and version", line, "medium")
    elif isinstance(base, str) and kind in REGISTRY_BASES and base.rstrip("/") != REGISTRY_BASES[kind]:
        run.add("mcp.other-registry", parts, f"the {shown} is fetched from {_piece(base, 200)}, not "
                                             f"{REGISTRY_BASES[kind]}, the one registry the MCP registry accepts for "
                                             "this type. Check that it is the registry you mean", line, "low")
    if kind == MCPB:
        digest = package.get("fileSha256")
        if not (isinstance(digest, str) and _SHA256.fullmatch(digest)):
            run.add("server.unhashed-bundle", parts, f"the {shown} is a bundle without \"fileSha256\", which the "
                                                     "registry's schema requires for it: a client cannot tell a "
                                                     "changed download from the one that was published", line)
        if _unencrypted(identifier):
            run.add("server.plain-http", parts, f"the {shown} is downloaded over plain http: whoever stands between "
                                                "the client and that host can hand over another program", line)
    hint = package.get("runtimeHint")
    words = ([hint] if isinstance(hint, str) else []) + _registry_words(package.get("runtimeArguments"))
    words += [identifier] + _registry_words(package.get("packageArguments"))
    variables = package.get("environmentVariables")
    env = {}
    for variable in (variables if isinstance(variables, list) else [])[:MAX_PLUGIN_ENTRIES]:
        if isinstance(variable, dict) and isinstance(variable.get("name"), str):
            value = variable.get("value", variable.get("default"))
            if value is not None:
                env[variable["name"]] = value
    entry = {"env": env}
    for level, said in launch.loading_env(entry):
        run.add("mcp.code-loading-env", parts, f"the {shown}: its environment variables set {said}", line, level)
    switched_off = launch.sandbox_off(words)
    if switched_off:
        run.add("mcp.sandbox-off", parts, f"the {shown}: its arguments give {', '.join(switched_off)}, which switches "
                                          "a browser's or a runtime's own protection off", line)
    _check_registries(run, parts, f"the {shown}", launch.registries_of(entry, words), line,
                      flagged=len(run.scan.findings) > before)


def reaches(finding: Finding, level: str) -> bool:
    """Whether a finding is at or above a level ("low", "medium", "high")."""
    return SEVERITY_ORDER[finding.level] >= SEVERITY_ORDER[level]
