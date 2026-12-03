"""What each run of the GitHub Action in .github/workflows/action-runs.yml must give, and the check of it.

The workflow copies one folder of tests/action_fixtures to the top of its checkout, runs the action from
the checkout on it (with `upload: false`), and then runs this file, which compares what the action gave
with EXPECTED: its two outputs, the SARIF log, the rule id and file of every result, and whether the
action's step failed. tests/test_sarif.py runs the action's script on the same folders, for every run the
workflow's matrix names, and holds them to the same table with the same function.

* clean: an AGENTS.md with an ordinary instruction and an .mcp.json with no servers. No command finds
  anything in them.
* planted: a finding of each kind the commands report. AGENTS.md holds a prompt injection (scan-repo's
  text rules, scan's detector); .claude/settings.json runs a program as a hook; .mcp.json starts a server
  from a package without an exact version and without the proxy (scan-repo's and doctor's launch checks,
  doctor's protection check).

scan-repo checks the whole checkout, with the fixture at its top: the rest of the repository has no agent
file (a test holds that), so what it finds is the fixture's. A result in another file is reported as one
that was not expected.

One result has no file, and is not about the folder: doctor's line about the installation agent-sentinel
runs from (UNPLACED). The action runs agent-sentinel from its own checked-out copy, which is not an
installed package, and doctor says so in every run. GitHub shows no result without a place in the
repository.

In the workflow it is started as `python -I tests/action_check.py`, with the environment variables of
ENVIRONMENT. Each problem is printed as an error annotation, which anyone can read on the run's page: the
log of a run can be downloaded only by someone with admin rights to the repository. Standard library only.
"""

import json
import os
import sys

SARIF_VERSION = "2.1.0"
TOOL = "agent-sentinel"
# The fixtures, as the workflow's matrix names them: folders of tests/action_fixtures.
FIXTURES = ("clean", "planted")

# (command, fixture): the exit code the action gives as its output, and every result that has a file, as
# (file, rule id). The commands are run from the top of the folder, so the files are named from there.
EXPECTED = {
    ("scan-repo", "clean"): ("0", set()),
    ("scan-repo", "planted"): ("1", {("AGENTS.md", "text.instruction_override"),
                                     (".claude/settings.json", "hook.runs-program"),
                                     (".mcp.json", "mcp.unpinned-package")}),
    ("doctor", "clean"): ("0", set()),
    ("doctor", "planted"): ("1", {(".mcp.json", "doctor.server-unprotected"),
                                  (".mcp.json", "launch.unpinned-package")}),
    ("scan", "clean"): ("0", set()),
    ("scan", "planted"): ("1", {("AGENTS.md", "instruction_override")}),
}
# The rule ids a result without a file may have, by command: doctor's lines about agent-sentinel's own
# installation, which is the action's checked-out copy here. No other result may lack a file.
UNPLACED = {"doctor": {"doctor.control-plane"}}

# The environment variables the workflow gives this file, and what each holds.
ENVIRONMENT = {
    "ACTION_COMMAND": "the action's input `command`",
    "ACTION_FIXTURE": "the folder of tests/action_fixtures the action ran on",
    "ACTION_FAIL_ON_FINDINGS": "the action's input `fail-on-findings`",
    "ACTION_OUTCOME": "the outcome of the action's step (success or failure), before continue-on-error",
    "ACTION_EXIT_CODE": "the action's output `exit-code`",
    "ACTION_SARIF_FILE": "the action's output `sarif-file`",
}
MAX_LOG_BYTES = 16 * 1024 * 1024  # of the log that is read


def expected_outcome(exit_code, fail_on_findings):
    """Whether the action's step fails, as its inputs say: for a finding (exit code 1) when fail-on-findings
    is "true". An error (exit code 2) always fails it, and writes no outputs."""
    return "failure" if exit_code != "0" and (exit_code != "1" or fail_on_findings == "true") else "success"


def check(command, fixture, fail_on_findings, outcome, exit_code, sarif_file):
    """The problems with what one run of the action gave (an empty list when there are none)."""
    if (command, fixture) not in EXPECTED:
        return [f"no expectation for the command {command!r} on the fixture {fixture!r}"]
    expected_code, expected_results = EXPECTED[(command, fixture)]
    problems = []
    if exit_code != expected_code:
        problems.append(f"the output exit-code is {exit_code!r}, expected {expected_code!r}")
    wanted = expected_outcome(expected_code, fail_on_findings)
    if outcome != wanted:
        problems.append(f"the action's step ended in {outcome!r}, expected {wanted!r} (fail-on-findings is "
                        f"{fail_on_findings!r})")
    if not sarif_file:
        return problems + ["the output sarif-file is empty"]
    try:
        with open(sarif_file, "rb") as written:
            log = json.loads(written.read(MAX_LOG_BYTES + 1).decode("utf-8"))
        (run,) = log["runs"]
        driver = run["tool"]["driver"]
        rules = {rule["id"] for rule in driver["rules"]}
        results = run["results"]
        (invocation,) = run["invocations"]
    except (OSError, ValueError, LookupError, TypeError) as problem:
        return problems + [f"the output sarif-file does not name a readable SARIF log ({type(problem).__name__})"]
    if log.get("version") != SARIF_VERSION or "sarif-2.1.0" not in str(log.get("$schema")):
        problems.append(f"the log is not SARIF {SARIF_VERSION}: version {log.get('version')!r}")
    if driver.get("name") != TOOL:
        problems.append(f"the log's tool is {driver.get('name')!r}, not {TOOL!r}")
    if str(invocation.get("exitCode")) != exit_code or invocation.get("executionSuccessful") is not True:
        problems.append(f"the log's invocation says exit code {invocation.get('exitCode')!r} and success "
                        f"{invocation.get('executionSuccessful')!r}")
    placed, unplaced = set(), []
    for result in results:
        rule = result.get("ruleId")
        if rule not in rules:
            problems.append(f"a result's rule id {rule!r} is not one of the log's rules")
        where = [location["physicalLocation"]["artifactLocation"]["uri"] for location in result.get("locations", [])
                 if "physicalLocation" in location]
        if where:
            placed.add((where[0], rule))
        else:
            unplaced.append(rule)
    for file, rule in sorted(expected_results - placed):
        problems.append(f"not found: {rule} in {file}")
    for file, rule in sorted(placed - expected_results):
        problems.append(f"found and not expected: {rule} in {file}")
    for rule in sorted(set(unplaced) - UNPLACED.get(command, set())):
        problems.append(f"found and not expected: {rule}, without a file")
    return problems


def annotation(text):
    """Text for one line of a workflow command: GitHub's escapes for a line break and the percent sign."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main():
    given = {name: os.environ.get(name, "").strip() for name in ENVIRONMENT}
    command, fixture = given["ACTION_COMMAND"], given["ACTION_FIXTURE"]
    problems = check(command, fixture, given["ACTION_FAIL_ON_FINDINGS"], given["ACTION_OUTCOME"],
                     given["ACTION_EXIT_CODE"], given["ACTION_SARIF_FILE"])
    title = annotation(f"the action's {command} on the {fixture} fixture")
    for problem in problems:
        print(f"::error title={title}::{annotation(problem)}")
    print(f"{title}: exit code {given['ACTION_EXIT_CODE']!r}, step {given['ACTION_OUTCOME']!r}: "
          + (f"{len(problems)} problem(s)" if problems else "as expected"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
