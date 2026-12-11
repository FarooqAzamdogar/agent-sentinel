"""agent-sentinel audit coverage: the tool calls of a Claude Code transcript that the audit log has no record of.

The transcripts here are written by the tests, in the shape Claude Code writes its session files; the hook
run at the end is the real one, in a temporary home.
"""

import json
import os
import subprocess
import sys
from unittest import mock

from cli_support import IsolatedHomeTest, run_cli
from support import ROOT
from agent_sentinel import cli_audit_coverage, cli_hook_selftest


def tool_use(call_id, tool, time="2026-12-11T10:00:00Z", session="s1", **extra):
    return {"type": "assistant", "sessionId": session, "timestamp": time, "message": {"role": "assistant", "content": [
        {"type": "text", "text": "Let me look."},
        {"type": "tool_use", "id": call_id, "name": tool, "input": {"command": "ls"}}]}, **extra}


def record(call_id, tool="Bash", event="call", action="allow"):
    return {"time": "2026-12-11T10:00:00+00:00", "session": "x", "event": event, "tool": tool, "call_id": call_id,
            "action": action, "reason": "r"}


class Coverage(IsolatedHomeTest):
    def lines(self, name, entries, raw=""):
        path = self.folder / name
        path.write_text("".join(json.dumps(entry) + "\n" for entry in entries) + raw, encoding="utf-8")
        return str(path)

    def coverage(self, log, *transcripts, options=()):
        arguments = ["audit", "coverage", log]
        for transcript in transcripts:
            arguments += ["--transcript", transcript]
        return run_cli(*arguments, *options)

    def test_every_call_with_a_record_passes(self):
        transcript = self.lines("t.jsonl", [{"type": "user", "message": {"content": "hi"}}, tool_use("toolu_A", "Bash"),
                                            tool_use("toolu_B", "Read")])
        log = self.lines("a.jsonl", [record("toolu_A"), record("toolu_B", "Read", action="block"),
                                     record("other")])
        code, out, err = self.coverage(log, transcript)
        self.assertEqual(code, 0, out + err)
        self.assertIn("2 tool call(s) in 1 session(s)", out)
        self.assertIn("[ok] every tool call", out)

    def test_a_call_without_a_record_fails_and_is_named(self):
        transcript = self.lines("t.jsonl", [tool_use("toolu_A", "Bash"),
                                            tool_use("toolu_B", "mcp__mail__send", time="2026-12-11T10:05:00Z")])
        log = self.lines("a.jsonl", [record("toolu_A")])
        code, out, _ = self.coverage(log, transcript)
        self.assertEqual(code, 1)
        self.assertIn("[fail] 1 tool call(s) the audit log has no record of", out)
        self.assertIn("2026-12-11T10:05:00Z  mcp__mail__send  toolu_B  session s1", out)
        code, out, _ = self.coverage(log, transcript, options=("--format", "json"))
        document = json.loads(out)
        self.assertEqual((document["passed"], document["calls"], document["with_record"]), (False, 2, 1))
        self.assertEqual([call["call_id"] for call in document["unseen"]], ["toolu_B"])

    def test_a_result_record_counts_and_an_ignored_tool_is_left_out(self):
        transcript = self.lines("t.jsonl", [tool_use("toolu_A", "Bash"), tool_use("toolu_T", "TodoWrite")])
        log = self.lines("a.jsonl", [record("toolu_A", event="result")])
        self.assertEqual(self.coverage(log, transcript)[0], 1)
        code, out, _ = self.coverage(log, transcript, options=("--ignore-tool", "TodoWrite"))
        self.assertEqual(code, 0, out)
        self.assertIn("1 of ignored tools left out", out)

    def test_several_transcripts_are_read_together(self):
        main = self.lines("main.jsonl", [tool_use("toolu_A", "Task")])
        agent = self.lines("agent.jsonl", [tool_use("toolu_S", "Bash", isSidechain=True)])
        log = self.lines("a.jsonl", [record("toolu_A", "Task")])
        code, out, _ = self.coverage(log, main, agent)
        self.assertEqual(code, 1)
        self.assertIn("2 file(s), 2 tool call(s)", out)
        self.assertIn("toolu_S", out)

    def test_an_unreadable_line_fails_but_a_half_written_last_line_does_not(self):
        log = self.lines("a.jsonl", [record("toolu_A")])
        half = self.lines("half.jsonl", [tool_use("toolu_A", "Bash")], raw='{"type": "assistant", "mess')
        self.assertEqual(self.coverage(log, half)[0], 0)
        broken = self.lines("broken.jsonl", [tool_use("toolu_A", "Bash")], raw="not json\n")
        code, out, _ = self.coverage(log, broken)
        self.assertEqual(code, 1)
        self.assertIn("1 transcript line(s) could not be read", out)

    def test_odd_entries_are_passed_over(self):
        entries = [{"type": "assistant", "message": {"content": "text only"}}, {"type": "assistant", "message": None},
                   {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": 5, "name": "Bash"},
                                                                 {"type": "tool_use", "id": "x" * 300, "name": "Bash"},
                                                                 {"type": "tool_use", "id": "toolu_Z"}]}},
                   [1, 2], "text", {"type": "user", "message": {"content": [{"type": "tool_result"}]}}]
        transcript = self.lines("t.jsonl", entries)
        code, out, _ = self.coverage(self.lines("a.jsonl", []), transcript)
        self.assertEqual(code, 0, out)
        self.assertIn("[info] the transcripts hold no tool call.", out)

    def test_usage_errors(self):
        log = self.lines("a.jsonl", [])
        self.assertEqual(run_cli("audit", "coverage", log)[0], 2)  # --transcript is required
        self.assertEqual(self.coverage(log, str(self.folder / "missing.jsonl"))[0], 2)
        self.assertEqual(self.coverage(log, str(self.folder))[0], 2)
        self.assertEqual(self.coverage(str(self.folder / "missing-log.jsonl"),
                                       self.lines("t.jsonl", [tool_use("toolu_A", "Bash")]))[0], 2)

    def test_the_real_hook_writes_the_ids_the_transcript_holds(self):
        """The id Claude Code gives the hook as tool_use_id is the one its transcript writes: run the hook."""
        policy = self.folder / "policy.json"
        policy.write_text(json.dumps({"default": "allow"}), encoding="utf-8")
        audit = self.folder / "hook-audit.jsonl"
        environment = dict(os.environ, PYTHONPATH=str(ROOT), AGENT_SENTINEL_HOME=str(self.folder / "as-home"))
        for call_id in ("toolu_01RealOne", "toolu_01RealTwo"):
            event = dict(cli_hook_selftest.sample_event("coverage-test", str(self.folder)), tool_use_id=call_id)
            event["tool_input"] = {"command": "ls"}
            done = subprocess.run(
                [sys.executable, "-m", "agent_sentinel", "hook", "claude-code", "--policy", str(policy),
                 "--audit", str(audit), "--state-dir", str(self.folder / "state")],
                input=json.dumps(event).encode(), capture_output=True, env=environment, timeout=120)
            self.assertEqual(done.returncode, 0, done.stderr)
        transcript = self.lines("t.jsonl", [tool_use("toolu_01RealOne", "Bash"), tool_use("toolu_01RealTwo", "Bash"),
                                            tool_use("toolu_01NeverHooked", "Bash")])
        code, out, _ = self.coverage(str(audit), transcript)
        self.assertEqual(code, 1, out)
        self.assertIn("2 of the calls have one", out)
        self.assertIn("toolu_01NeverHooked", out)
        self.assertNotIn("toolu_01RealOne  ", out)

    def test_the_bounds_are_checked(self):
        transcript = self.lines("t.jsonl", [tool_use("toolu_A", "Bash"), tool_use("toolu_B", "Bash")])
        with mock.patch.object(cli_audit_coverage, "MAX_CALLS", 1):
            self.assertEqual(self.coverage(self.lines("a.jsonl", []), transcript)[0], 2)
        with mock.patch.object(cli_audit_coverage, "MAX_TRANSCRIPT_BYTES", 10):
            self.assertEqual(self.coverage(self.lines("a.jsonl", []), transcript)[0], 2)
