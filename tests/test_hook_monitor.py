"""Monitor mode for the hooks (--monitor): what the policy would block is recorded, and nothing is blocked."""

import json
import unittest
from unittest import mock

from cli_support import IsolatedHomeTest, run_cli
from agent_sentinel import __version__, codex_config, control_plane
from agent_sentinel.wrapping import PythonCheck

POLICY = {"default": "allow", "tools": {"Read": "block"}}
EVENT = {"session_id": "s", "transcript_path": "/t.jsonl", "cwd": "/p", "hook_event_name": "PreToolUse",
         "tool_name": "Read", "tool_use_id": "t", "tool_input": {"file_path": "notes.txt"},
         "permission_mode": "default"}


class HookMonitorMode(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        check = mock.patch("agent_sentinel.cli_hook.this_python", return_value=PythonCheck(True, __version__))
        check.start()
        self.addCleanup(check.stop)
        self.policy = self.write("policy.json", POLICY)
        self.audit = self.folder / "audit.jsonl"

    def answer(self, *words):
        code, out, _ = run_cli("hook", "claude-code", "--policy", self.policy, "--audit", self.audit,
                               "--state-dir", self.folder / "state", *words, stdin=json.dumps(EVENT).encode())
        return code, json.loads(out) if out.strip() else {}

    def records(self):
        return [json.loads(line) for line in self.audit.read_text(encoding="utf-8").splitlines()]

    def test_without_it_the_call_is_refused(self):
        code, out = self.answer()
        self.assertEqual((code, out["hookSpecificOutput"]["permissionDecision"]), (0, "deny"))

    def test_with_it_the_call_goes_on_and_the_block_is_recorded(self):
        code, out = self.answer("--monitor")
        self.assertEqual(code, 0)
        self.assertNotEqual(out.get("hookSpecificOutput", {}).get("permissionDecision"), "deny")
        self.assertIn("would_block", [record["action"] for record in self.records()])

    def test_install_writes_it_into_the_hook_entry(self):
        code, out, _ = run_cli("hook", "install", "claude-code", "--policy", self.policy, "--monitor")
        self.assertEqual(code, 0)
        self.assertIn('"--monitor"', out)

    def test_doctor_says_an_entry_runs_in_monitor_mode(self):
        handler = {"type": "command", "command": "/usr/bin/python3",
                   "args": ["-I", "-m", "agent_sentinel", "hook", "claude-code", "--policy", "/p.json", "--monitor"],
                   "timeout": 30, "onFailure": "block"}
        texts = [text for _, text in control_plane.weakened_problems("PreToolUse", {"matcher": "*"}, handler)]
        self.assertTrue(any("monitor mode" in text for text in texts), texts)

    def test_doctor_says_so_for_the_other_hosts_too(self):
        words = ["/usr/bin/python3", "-I", "-m", "agent_sentinel", "hook", "codex", "--policy", "/p.json", "--monitor"]
        problems = codex_config._words_problems(words, "posix")
        self.assertEqual([problem for problem in problems if "monitor mode" in problem] != [], True)
        self.assertFalse(any("does not write" in problem for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
