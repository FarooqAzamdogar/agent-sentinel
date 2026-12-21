"""benchmarks/hook_speed.py must time a checked, allowed event in an isolated home."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

from cli_support import IsolatedHomeTest, run_cli
from support import ROOT, audit_records

from agent_sentinel import claude_hooks, templates

SCRIPT = ROOT / "benchmarks" / "hook_speed.py"
_spec = importlib.util.spec_from_file_location("hook_speed", SCRIPT)
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)


class HookSpeed(IsolatedHomeTest):
    def test_each_sample_reaches_the_policy_and_passes(self):
        policy = self.write("policy.json", templates.template("claude-code"))
        cases = bench._hook_cases(self.project, policy)
        self.assertEqual({event["tool_name"] for _, _, event in cases}, {"Read", "Bash", "WebFetch"})
        for name, words, event in cases:
            with self.subTest(case=name):
                self.assertNotIn("--monitor", words)
                self.assertEqual(event["cwd"], str(self.project))
                data = bench._stdin(event, name)
                self.assertEqual(claude_hooks.read_event(data)["tool_name"], event["tool_name"])
                audit = self.folder / (event["tool_name"] + ".jsonl")
                status, out, err = run_cli(*words, "--audit", audit, "--audit-required", stdin=data)
                self.assertEqual((status, out), (0, ""), err)
                kind = "call" if event["hook_event_name"] == "PreToolUse" else "result"
                decisions = [(r["event"], r["tool"], r["action"]) for r in audit_records(audit)
                             if r["event"] in ("call", "result")]
                self.assertEqual(decisions, [(kind, event["tool_name"], "allow")])

    def test_transcript_follows_the_session_without_creating_a_file(self):
        name, _, sample = bench._hook_cases(self.project, self.folder / "policy.json")[0]
        first, last, following = (json.loads(bench._stdin(sample, name, n))
                                  for n in (0, bench.CALLS_PER_SESSION - 1, bench.CALLS_PER_SESSION))
        self.assertEqual(first["session_id"], last["session_id"])
        self.assertNotEqual(last["session_id"], following["session_id"])
        for record in (first, last, following):
            path = Path(record["transcript_path"])
            self.assertEqual(path, self.project / (record["session_id"] + ".jsonl"))
            self.assertFalse(path.exists())
        self.assertEqual(bench._stdin(None, "python"), b"")

    def test_child_configuration_and_search_paths_belong_to_the_benchmark(self):
        outside = {name: "outside" for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME",
                                                 "HOMEDRIVE", "HOMEPATH", "PYTHONHOME", "EXAMPLE_API_TOKEN")}
        with mock.patch.dict(os.environ, outside, clear=True):
            env = bench._environment(self.user)
            self.assertEqual(dict(os.environ), outside)
        self.assertFalse(outside.keys() & env.keys())
        self.assertEqual(env["PYTHONPATH"], str(ROOT))
        for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "AGENT_SENTINEL_HOME"):
            with self.subTest(variable=name):
                self.assertTrue(Path(env[name]).is_relative_to(self.user))

    def test_an_error_or_a_hook_decision_invalidates_each_measurement(self):
        env = bench._environment(self.user)
        for status, output in ((2, b""), (0, b'{"decision": "block"}')):
            response = subprocess.CompletedProcess([], status, output, b"")
            with mock.patch.object(subprocess, "run", return_value=response):
                for probe, args in (
                    (bench._wall_time, (["python"], {"cwd": str(self.project)}, "test", env, 1)),
                    (bench._import_times, ([], [], b"{}", env)),
                    (bench._peak_memory, ([], b"{}", env)),
                ):
                    with self.subTest(probe=probe.__name__, status=status), self.assertRaises(SystemExit):
                        probe(*args)

    def test_the_memory_probe_preserves_a_text_exit_error(self):
        # The benchmark embeds its interpreter probe in a -c program. Supply a CLI that exits with an
        # error message, which Python reports as a nonzero exit even though the code is not an integer.
        self.write("project/agent_sentinel/__init__.py", "")
        self.write("project/agent_sentinel/__main__.py", "def main(argv):\n    raise SystemExit('probe failed')\n")
        env = bench._environment(self.user, {"PYTHONPATH": str(self.project)})
        result = subprocess.run([sys.executable, "-c", bench._PEAK_MEMORY_PROGRAM, "test"],
                                cwd=self.user, env=env, capture_output=True, timeout=60, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"probe failed", result.stderr)
        self.assertIn(b"peak-bytes", result.stderr)
