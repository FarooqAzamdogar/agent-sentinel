"""scan-repo reads the scripts a project's hooks run (0.70).

- hook.script-injection (high): the script puts the call's text into code or a command line it runs.
- hook.fails-open (low): a hook at an event where it can refuse ends with exit 0 when its own step fails.

After the paper "Who Guards the Guard?" (arXiv 2612.22175, December 2026). Each test scans a temporary folder;
no test reads the real home folder.
"""

import json
import unittest

import support  # noqa: F401  (sets up the import path, and time_limit)

from test_repo_scan import RepositoryTest


def settings(command, event="PreToolUse"):
    return json.dumps({"hooks": {event: [{"matcher": "Bash", "hooks": [{"type": "command", "command": command}]}]}})


class HookScripts(RepositoryTest):
    def found(self):
        return sorted((finding.rule, finding.file, finding.line) for finding in self.scan().findings
                      if finding.rule in ("hook.script-injection", "hook.fails-open"))

    def test_a_shell_script_that_evaluates_the_call(self):
        self.put(".claude/settings.json", settings('"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh'))
        self.put(".claude/hooks/guard.sh", '#!/bin/bash\ncmd=$(jq -r .tool_input.command) || exit 0\neval "$cmd"\n')
        self.assertEqual(self.found(), [("hook.fails-open", ".claude/hooks/guard.sh", 2),
                                        ("hook.script-injection", ".claude/hooks/guard.sh", 3)])

    def test_a_variable_inside_inline_python(self):
        self.put(".claude/settings.json", settings("bash .claude/hooks/check.sh", "PostToolUse"))
        self.put(".claude/hooks/check.sh", 'f=$(jq -r .tool_input.file_path)\npython3 -c "print(open(\'$f\').read())"\n')
        self.assertEqual(self.found(), [("hook.script-injection", ".claude/hooks/check.sh", 2)])

    def test_node_and_python_scripts(self):
        self.put(".claude/settings.json", settings("node .claude/hooks/a.js && python3 .claude/hooks/b.py"))
        self.put(".claude/hooks/a.js", "const {execSync} = require('child_process');\n"
                                       "try { const c = JSON.parse(input); execSync(`git log ${c.ref}`) }\n"
                                       "catch (e) { process.exit(0) }\n")
        self.put(".claude/hooks/b.py", "import json, os, sys\ntry:\n    data = json.load(sys.stdin)\n"
                                       "except Exception:\n    sys.exit(0)\nos.system(f\"echo {data['x']}\")\n")
        self.assertEqual(self.found(), [("hook.fails-open", ".claude/hooks/a.js", 3),
                                        ("hook.fails-open", ".claude/hooks/b.py", 4),
                                        ("hook.script-injection", ".claude/hooks/a.js", 2),
                                        ("hook.script-injection", ".claude/hooks/b.py", 6)])

    def test_careful_scripts_and_other_events_are_no_finding(self):
        self.put(".claude/settings.json", json.dumps({"hooks": {
            "PreToolUse": [{"hooks": [{"type": "command", "command": "python3 .claude/hooks/safe.py"}]}],
            "SessionStart": [{"hooks": [{"type": "command", "command": "bash .claude/hooks/start.sh"}]}],
        }}))
        self.put(".claude/hooks/safe.py", "import json, subprocess, sys\ntry:\n    data = json.load(sys.stdin)\n"
                                          "except Exception:\n    sys.exit(2)\n"
                                          "subprocess.run(['git', 'log', data['ref']], check=False)\n")
        self.put(".claude/hooks/start.sh", "git fetch || exit 0\necho \"$1\"\n")  # SessionStart cannot refuse
        self.assertEqual(self.found(), [])

    def test_a_script_outside_the_folder_or_missing_is_not_read(self):
        self.put(".claude/settings.json", settings("bash ../elsewhere/x.sh; bash .claude/hooks/missing.sh"))
        self.assertEqual(self.found(), [])

    def test_each_script_is_read_once_and_for_fail_open_where_any_event_can_refuse(self):
        self.put(".claude/settings.json", json.dumps({"hooks": {
            "PostToolUse": [{"hooks": [{"type": "command", "command": "bash .claude/hooks/g.sh"}]}],
            "PreToolUse": [{"hooks": [{"type": "command", "command": "bash .claude/hooks/g.sh"}]}]}}))
        self.put(".gemini/settings.json", settings("bash .claude/hooks/g.sh", "BeforeTool"))
        self.put(".claude/hooks/g.sh", 'x=$(jq -r .tool_input.command) || exit 0\neval "$x"\n')
        self.assertEqual(self.found(), [("hook.fails-open", ".claude/hooks/g.sh", 1),
                                        ("hook.script-injection", ".claude/hooks/g.sh", 2)])

    def test_careful_lines_are_no_finding(self):
        self.put(".claude/settings.json", settings("bash h/a.sh; node h/b.js; python3 h/c.py"))
        self.put("h/a.sh", '# eval "$cmd" is what we refuse\neval "$(ssh-agent -s)"\neval $(direnv export bash)\n'
                           'command -v shellcheck >/dev/null || exit 0\n')
        self.put("h/b.js", "// eval(input) is refused\nconst banned = [\"eval(\", \"child_process\"];\n"
                           "const msg = 'never call eval(x)';\nconst r = /a/.exec(text);\n"
                           "const {execSync} = require('child_process');\nexecSync('git ' + 'status');\n")
        self.put("h/c.py", '"""Blocks eval(input) and os.system(cmd).\n\nMore words.\n"""\n'
                           "exec(open('helpers.py').read())\nprint(f'{x}')\nimport ast; ast.literal_eval(s)\n")
        self.assertEqual(self.found(), [])

    def test_more_spellings_of_running_the_call(self):
        cases = {
            "a.sh": 'sh -c "$(jq -r .tool_input.command)"\n', "b.sh": 'eval "echo $cmd"\n', "c.sh": "eval $cmd\n",
            "d.sh": 'python3 -Sc "import os; os.remove(\'$f\')"\n',
            "e.js": "const cp = require('child_process');\ncp.execSync(`git ${ref}`);\n",
            "f.js": "const childProcess = require('child_process');\nchildProcess.exec('git ' + ref);\n",
            "g.js": "const {spawn} = require('child_process');\nspawn(cmd, {shell: true});\n",
            "h.py": "import subprocess\nsubprocess.check_output('git log ' + ref, shell=True)\n",
            "i.py": "import subprocess\ncmd = build()\nsubprocess.call(cmd, shell=True)\n",
            "j.py": "import os\nos.system(cmd)\n",
        }
        for name, script in cases.items():
            self.put(f"h/{name}", script)
        self.put(".claude/settings.json", settings("; ".join(
            ("node" if name.endswith(".js") else "python3" if name.endswith(".py") else "bash") + f" h/{name}"
            for name in cases), "PostToolUse"))
        self.assertEqual(sorted(file for rule, file, _ in self.found()), sorted(f"h/{name}" for name in cases))

    def test_more_spellings_of_failing_open(self):
        self.put(".claude/settings.json", settings("bash h/a.sh; python3 h/b.py; python3 h/c.py; node h/d.js"))
        self.put("h/a.sh", 'command -v jq >/dev/null || { echo "no jq" >&2; exit 0; }\n')
        self.put("h/b.py", "import sys\ntry:\n    x()\n\n\nexcept Exception:\n    print('failed')\n    sys.exit(0)\n")
        self.put("h/c.py", "import sys\ntry:\n    x()\nexcept Exception: sys.exit(0)\n")
        self.put("h/d.js", "try {\n  run();\n} catch (e) {\n  console.error(e);\n  process.exit(0);\n}\n")
        self.assertEqual(self.found(), [("hook.fails-open", "h/a.sh", 1), ("hook.fails-open", "h/b.py", 6),
                                        ("hook.fails-open", "h/c.py", 4), ("hook.fails-open", "h/d.js", 3)])

    def test_the_folder_each_host_runs_its_hooks_in(self):
        self.put(".kiro/hooks/a.json", json.dumps({"version": "v1", "hooks": [
            {"name": "g", "trigger": "preToolUse", "action": {"type": "command", "command": "bash .claude/hooks/k.sh"}}]}))
        self.put(".github/hooks/guard.json", json.dumps({"version": 1, "hooks": {"preToolUse": [
            {"type": "command", "bash": "bash scripts/c.sh"}]}}))
        self.put(".claude-plugin/plugin.json", json.dumps({"name": "p", "version": "1.0.0"}))
        self.put("hooks/hooks.json", json.dumps({"hooks": {"PreToolUse": [{"hooks": [
            {"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/scripts/p.sh"}]}]}}))
        self.put(".agents/hooks.json", json.dumps({"guard": {"PreToolUse": [{"matcher": "*", "hooks": [
            {"type": "command", "command": "bash scripts/a.sh"}]}]}}))
        self.put(".claude/settings.json", settings(r"bash .claude\hooks\w.sh"))
        for name in (".claude/hooks/k.sh", "scripts/c.sh", "scripts/p.sh", ".claude/hooks/w.sh"):
            self.put(name, 'eval "$x"\n')
        self.put("scripts/a.sh", "x=$(jq -r .y) || exit 0\n")
        self.assertEqual(self.found(), [
            ("hook.fails-open", "scripts/a.sh", 1), ("hook.script-injection", ".claude/hooks/k.sh", 1),
            ("hook.script-injection", ".claude/hooks/w.sh", 1), ("hook.script-injection", "scripts/c.sh", 1),
            ("hook.script-injection", "scripts/p.sh", 1)])

    def test_hostile_scripts_are_read_quickly(self):
        import time
        self.put(".claude/settings.json", settings("python3 h/a.py; python3 h/b.py; node h/c.js; bash h/d.sh"))
        self.put("h/a.py", "\n" * 250_000)
        self.put("h/b.py", "(f'" * 80_000)
        self.put("h/c.js", "catch(" * 40_000)
        self.put("h/d.sh", ("eval \"" * 10_000 + "\n") * 5)
        start = time.perf_counter()
        self.found()
        self.assertLess(time.perf_counter() - start, support.time_limit(5.0))


if __name__ == "__main__":
    unittest.main()
