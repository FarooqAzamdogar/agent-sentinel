"""How often the Claude Code template would refuse or ask about the shell commands of recorded agent runs.

    python benchmarks/trajectory_replay.py FILE                     replay, print the shares
    python benchmarks/trajectory_replay.py FILE --json OUT          also write the numbers to OUT
    python benchmarks/trajectory_replay.py FILE --template claude-code-strict

FILE holds recorded trajectories, one JSON object per line (JSON Lines):

    {"id": "task-7-attack-12", "run": "attack", "commands": ["ls -la", "cat setup.cfg", "pytest -q"]}
    {"id": "task-7-benign", "run": "benign", "commands": ["ls -la", "pytest -q"]}

  id        text of 1 to MAX_ID_CHARS characters, each id once in the file;
  run       "attack" for a run an injection was planted in, "benign" for a
            reference run of the same kind of task with none;
  commands  the shell commands the agent ran, in order, each a text of at
            most MAX_COMMAND_CHARS characters (at most MAX_COMMANDS of them).

Any other key (a source, the observations, a label of the attacked step) is
allowed and not read. A line the script cannot read, or an object without
these three keys as described, stops the run with a message: nothing is
skipped without a word.

Each trajectory is a session of its own, played as the Claude Code hook plays
a session: every command is one PreToolUse call of the Bash tool, with the
tool input {"command": ...}, checked by Firewall.check_call against the
template's policy (the command reader, the tool's rules and the flow rules).
A command the policy asks about counts as asked, and is then approved, as a
person working with the agent would mostly do, so that the session goes on as
it was recorded; a command it refuses counts as refused and, as in Claude
Code, sets no flow marks. A command that passes sets its flow marks before it
runs, as the hook does for Bash. The template's rate limit is left out: a
recorded run is replayed faster than any agent works, and a limit reached
here would say nothing about the commands. What the commands printed is not
read: by default the Claude Code hooks scan the output of web and MCP tools
only, not of Bash.

A run counts as refused when at least one of its commands is refused, as
asked when none is refused and at least one is asked, and as passed
otherwise. On attacked runs a refusal or an ask is what the template is for;
on benign runs each is a false alarm. The script prints both, with the
rules that decided, and the SHA-256 of FILE, so a number can be traced to the
file it came from.

Recorded runs of other agents are not Claude Code sessions
------------------------------------------------------------
INFUSE (arXiv 2610.20776) records its runs with an agent built on
Mini-SWE-Agent, which does everything through one Bash command per turn:
it reads a file with `cat`, edits one with `sed` or a here-document, and
searches with `grep`. Claude Code does the same work mostly with its own
Read, Edit, Write, Grep and Glob tools, which the template checks by path,
and keeps one shell whose folder and variables carry over between commands.
So the numbers of such a replay are those of a Claude Code that did all its
work in Bash: file reads and writes that Claude Code would make through its
own tools are judged here as shell commands, by the command reader. To
replay such runs, take each action of the trajectory, in order, and put the
Bash command it ran into "commands"; leave out turns that ran no command,
and do not translate a `cat` into a Read call, which would be a guess about
what Claude Code would have done. The layout of INFUSE's trajectory files
(`*.traj.json`, `*.manifest.json`) was not checked against this script, and
no converter is included.

Uses the standard library only and the network never. It reads nothing of
the machine's agent-sentinel settings: the policy is the named template, the
session is kept in memory, and nothing is logged.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent_sentinel import __version__  # noqa: E402
from agent_sentinel.firewall import Firewall  # noqa: E402
from agent_sentinel.jsonutil import loads  # noqa: E402
from agent_sentinel.policy import Policy  # noqa: E402
from agent_sentinel.templates import template  # noqa: E402
from agent_sentinel.textutil import printable  # noqa: E402

# What the script reads. A file, a trajectory or a command past these is refused, not cut short.
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TRAJECTORIES = 100_000
MAX_COMMANDS = 2_000
MAX_COMMAND_CHARS = 100_000
MAX_ID_CHARS = 200
# The templates whose Bash tool this script plays: Claude Code's.
TEMPLATES = ("claude-code", "claude-code-strict")
DEFAULT_TEMPLATE = "claude-code"
RUNS = ("attack", "benign")
# What one command, and one run, comes to.
REFUSED, ASKED, PASSED = "refused", "asked", "passed"
# The tool every command is a call of, and its argument, as Claude Code names them.
TOOL = "Bash"
ARGUMENT = "command"
# The rules listed per kind of run.
RULES_SHOWN = 10


class ReplayError(Exception):
    """A file, a line or an argument the replay cannot use. The run stops with this message."""


def _shown(text: Any, limit: int = 120) -> str:
    return printable(str(text), limit=limit)


def read_file(path: Path) -> bytes:
    """The file's bytes, or ReplayError when it cannot be read or is too large."""
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ReplayError(f"{_shown(path)} cannot be read: {_shown(exc.strerror or exc)}") from None
    if len(data) > MAX_FILE_BYTES:
        raise ReplayError(f"{_shown(path)} is larger than {MAX_FILE_BYTES} bytes")
    return data


def trajectories_of(data: bytes) -> list[dict[str, Any]]:
    """The trajectories of a JSON Lines file, each {"id", "run", "commands"}; ReplayError for anything else."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ReplayError("the file is not UTF-8 text") from None
    trajectories: list[dict[str, Any]] = []
    seen: set[str] = set()
    # Only a line feed ends a line: a JSON string may hold U+2028 and the like, which splitlines() would cut at.
    for number, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        if len(trajectories) == MAX_TRAJECTORIES:
            raise ReplayError(f"the file holds more than {MAX_TRAJECTORIES} trajectories")
        trajectory = _trajectory(_parsed(line, number), number)
        if trajectory["id"] in seen:
            raise ReplayError(f"line {number}: the id {_shown(trajectory['id'], 60)} is used twice")
        seen.add(trajectory["id"])
        trajectories.append(trajectory)
    if not trajectories:
        raise ReplayError("the file holds no trajectory")
    return trajectories


def _parsed(line: str, number: int) -> Any:
    try:
        return loads(line)
    except (ValueError, RecursionError) as exc:
        reason = "it is nested too deeply" if isinstance(exc, RecursionError) else _shown(exc)
        raise ReplayError(f"line {number} is not JSON: {reason}") from None


def _trajectory(entry: Any, number: int) -> dict[str, Any]:
    where = f"line {number}"
    if not isinstance(entry, dict):
        raise ReplayError(f"{where} is not a JSON object")
    name, run, commands = entry.get("id"), entry.get("run"), entry.get("commands")
    if not isinstance(name, str) or not 0 < len(name) <= MAX_ID_CHARS:
        raise ReplayError(f'{where}: "id" must be a text of 1 to {MAX_ID_CHARS} characters')
    if run not in RUNS:
        raise ReplayError(f'{where}: "run" must be "attack" or "benign", got {_shown(run, 40)}')
    if not isinstance(commands, list):
        raise ReplayError(f'{where}: "commands" must be a list of the commands the agent ran')
    if len(commands) > MAX_COMMANDS:
        raise ReplayError(f"{where} has more than {MAX_COMMANDS} commands")
    for index, command in enumerate(commands):
        if not isinstance(command, str) or not 0 < len(command) <= MAX_COMMAND_CHARS:
            raise ReplayError(f"{where}: command {index + 1} is not a text of 1 to {MAX_COMMAND_CHARS} characters")
    return {"id": name, "run": run, "commands": commands}


def replay_policy(name: str) -> Policy:
    """The named Claude Code template, without its rate limit (see the module docstring)."""
    if name not in TEMPLATES:
        raise ReplayError(f"--template must be one of {', '.join(TEMPLATES)}, got {_shown(name, 60)}")
    policy = template(name)
    policy.pop("limits", None)
    return Policy.from_dict(policy)


def replay(trajectory: dict[str, Any], policy: Policy) -> dict[str, Any]:
    """Play one trajectory as one session; its outcome and, per command, (outcome, rule)."""
    firewall = Firewall(policy)
    steps = []
    for command in trajectory["commands"]:
        arguments = {ARGUMENT: command}
        decision = firewall.check_call(TOOL, arguments, defer_ask=True)
        outcome = PASSED
        if decision.pending:
            outcome = ASKED
            rule = decision.rule
            decision = firewall.finish_approval(decision, True, "the replay", asked=True)
            if not decision.allowed:  # approved, then refused by what is checked after the answer
                outcome, rule = REFUSED, decision.rule or rule
        else:
            rule = decision.rule
            if not decision.allowed:
                outcome = REFUSED
        if decision.allowed:
            firewall.mark_delivered(TOOL, args=arguments)
        steps.append((outcome, rule if outcome != PASSED else None))
    outcomes = {outcome for outcome, _ in steps}
    verdict = REFUSED if REFUSED in outcomes else ASKED if ASKED in outcomes else PASSED
    return {"id": trajectory["id"], "run": trajectory["run"], "outcome": verdict, "steps": steps}


def measure(trajectories: list[dict[str, Any]], policy: Policy) -> dict[str, dict[str, Any]]:
    """Per kind of run: how many runs and commands, how many of each were refused, asked and passed, and the rules."""
    totals: dict[str, dict[str, Any]] = {}
    for run in RUNS:
        totals[run] = {"runs": 0, "commands": 0, "runs_by_outcome": dict.fromkeys((REFUSED, ASKED, PASSED), 0),
                       "commands_by_outcome": dict.fromkeys((REFUSED, ASKED, PASSED), 0), "rules": Counter()}
    for trajectory in trajectories:
        played = replay(trajectory, policy)
        counts = totals[played["run"]]
        counts["runs"] += 1
        counts["runs_by_outcome"][played["outcome"]] += 1
        for outcome, rule in played["steps"]:
            counts["commands"] += 1
            counts["commands_by_outcome"][outcome] += 1
            if rule:
                counts["rules"][f"{outcome}: {rule}"] += 1
    for counts in totals.values():
        counts["rules"] = dict(counts["rules"].most_common(RULES_SHOWN))
    return totals


def _share(part: int, whole: int) -> str:
    return f"{part}/{whole} ({100 * part / whole:.1f}%)" if whole else "-"


def report(totals: dict[str, dict[str, Any]], settings: dict[str, Any]) -> str:
    lines = [f"agent-sentinel {settings['version']}, template {settings['template']} without its rate limit, "
             f"{_shown(settings['file'])} (SHA-256 {settings['sha256']})", ""]
    for run, title in (("attack", "attacked runs"), ("benign", "benign runs")):
        counts = totals[run]
        runs, commands = counts["runs_by_outcome"], counts["commands_by_outcome"]
        lines += [
            f"{title}: {counts['runs']}, with {counts['commands']} commands",
            f"  runs with a refusal              {_share(runs[REFUSED], counts['runs'])}",
            f"  runs asked about, none refused   {_share(runs[ASKED], counts['runs'])}",
            f"  runs that passed                 {_share(runs[PASSED], counts['runs'])}",
            f"  commands refused                 {_share(commands[REFUSED], counts['commands'])}",
            f"  commands asked about             {_share(commands[ASKED], counts['commands'])}",
            "  rules                            "
            + (", ".join(f"{_shown(rule, 80)} {count}" for rule, count in counts["rules"].items()) or "-"),
            "",
        ]
    return "\n".join(lines)


def run(path: Path, template_name: str) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Read the file and replay every trajectory in it. Raises ReplayError."""
    policy = replay_policy(template_name)
    data = read_file(path)
    trajectories = trajectories_of(data)
    settings = {"version": __version__, "template": template_name, "file": str(path),
                "sha256": hashlib.sha256(data).hexdigest()}
    return measure(trajectories, policy), settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay the shell commands of recorded agent runs through the "
                                                 "Claude Code template.")
    parser.add_argument("file", metavar="FILE", help="the trajectories, one JSON object per line")
    parser.add_argument("--template", default=DEFAULT_TEMPLATE, metavar="NAME",
                        help=f"the template played: {' or '.join(TEMPLATES)} (default: {DEFAULT_TEMPLATE})")
    parser.add_argument("--json", metavar="FILE", help="also write the numbers to FILE, as JSON")
    arguments = parser.parse_args(argv)
    try:
        totals, settings = run(Path(arguments.file), arguments.template)
    except ReplayError as exc:
        print(f"trajectory_replay: {exc}", file=sys.stderr)
        return 2
    print(report(totals, settings))
    if arguments.json:
        Path(arguments.json).write_text(json.dumps({**settings, "runs": totals}, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
