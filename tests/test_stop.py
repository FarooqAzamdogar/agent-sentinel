"""agent-sentinel stop and resume: one file that makes every hook and proxy refuse every call."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from cli_support import IsolatedHomeTest, run_cli
from support import ROOT
from test_proxy import Harness, call, request
from agent_sentinel import Firewall, Policy, cli_resume, home, templates
from agent_sentinel.commands import read_command

ALLOW_ALL = Policy.from_dict({"default": "allow"})
ASK_ALL = Policy.from_dict({"default": "ask"})


class TheFirewallStops(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        self.stop = self.folder / "STOP"

    def test_without_the_file_nothing_changes(self):
        self.assertTrue(Firewall(ALLOW_ALL, stop_file=self.stop).check_call("read", {}).allowed)
        self.assertIsNone(Firewall(ALLOW_ALL).stopped())  # the library looks for no file unless told to

    def test_with_the_file_every_call_is_refused_in_monitor_mode_too(self):
        self.stop.write_text("docs server changed\nsince 2026-12-11T00:00:00Z\n", encoding="utf-8")
        for monitor in (False, True):
            with self.subTest(monitor=monitor):
                decision = Firewall(ALLOW_ALL, monitor=monitor, stop_file=self.stop).check_call("read", {"p": 1})
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.rule, "stop")
                self.assertIn("docs server changed", decision.reason)  # the operator's reason
                self.assertNotIn("resume", decision.public_reason)  # the agent is not told how to lift it
                self.assertNotIn("docs server", decision.public_reason)

    def test_it_is_looked_at_for_every_call(self):
        firewall = Firewall(ALLOW_ALL, stop_file=self.stop)
        self.assertTrue(firewall.check_call("read", {}).allowed)
        self.stop.write_text("x", encoding="utf-8")
        self.assertFalse(firewall.check_call("read", {}).allowed)
        self.stop.unlink()
        self.assertTrue(firewall.check_call("read", {}).allowed)

    def test_a_stop_file_that_cannot_be_read_counts_as_there(self):
        self.stop.mkdir()  # a folder where the file belongs: it cannot be read, so it may be a stop
        decision = Firewall(ALLOW_ALL, stop_file=self.stop).check_call("read", {})
        self.assertEqual((decision.allowed, decision.rule), (False, "stop"))
        self.assertIn("could not be read", decision.reason)

    def test_a_call_that_waited_is_not_approved_after_a_stop(self):
        firewall = Firewall(ASK_ALL, stop_file=self.stop)
        pending = firewall.check_call("write", {"x": 1}, defer_ask=True)
        self.assertTrue(pending.pending)
        self.stop.write_text("x", encoding="utf-8")
        final = firewall.finish_approval(pending, True, "dialog")
        self.assertEqual((final.allowed, final.rule), (False, "stop"))

    def test_the_audit_record_names_the_rule(self):
        audit = self.folder / "audit.jsonl"
        self.stop.write_text("x", encoding="utf-8")
        Firewall(ALLOW_ALL, audit, stop_file=self.stop).check_call("read", {})
        blocks = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()
                  if json.loads(line).get("action") == "block"]
        self.assertEqual([record["rule"] for record in blocks], ["stop"])


class TheProxyStops(IsolatedHomeTest):
    def test_calls_and_prompts_are_refused_while_stopped(self):
        stop = self.folder / "STOP"
        stop.write_text("x", encoding="utf-8")
        h = Harness(firewall=Firewall(ALLOW_ALL, stop_file=stop))
        for message in (call(6, "echo", {}), request(7, "prompts/get", {"name": "greet"})):
            with self.subTest(method=message["method"]):
                h.from_client(message)
                self.assertEqual(h.sent_to_server(), [])
                self.assertIn("Blocked by agent-sentinel", json.dumps(h.sent_to_client()))


class TheCommands(IsolatedHomeTest):
    def stop_file(self):
        return home.stop_file(home.home_folder())

    def test_stop_writes_the_file_with_the_reason(self):
        code, out, err = run_cli("stop", "--reason", "the docs   server changed")
        self.assertEqual(code, 0, err)
        self.assertIn("stopped", out)
        self.assertTrue(self.stop_file().read_text(encoding="utf-8").startswith("the docs server changed\nsince "))
        code, out, _ = run_cli("stop")
        self.assertEqual(code, 0)
        self.assertIn("it was already", out)

    def test_stop_refuses_a_reason_too_long(self):
        self.assertEqual(run_cli("stop", "--reason", "x" * 201)[0], 2)

    def test_resume_runs_only_in_a_terminal(self):
        run_cli("stop")
        code, _, err = run_cli("resume", stdin=b"resume\n")
        self.assertEqual(code, 2)
        self.assertIn("only in a terminal", err)
        self.assertTrue(self.stop_file().exists())

    def test_resume_in_a_terminal_lifts_it_only_for_the_word(self):
        run_cli("stop", "--reason", "checking")
        with mock.patch.object(cli_resume, "_is_terminal", return_value=True):
            code, out, _ = run_cli("resume", stdin=b"yes\n")
            self.assertEqual(code, 1)
            self.assertIn("checking", out)  # it shows why it was stopped
            self.assertTrue(self.stop_file().exists())
            code, out, _ = run_cli("resume", stdin=b"resume\n")
            self.assertEqual(code, 0)
            self.assertFalse(self.stop_file().exists())
            code, out, _ = run_cli("resume", stdin=b"resume\n")
            self.assertEqual(code, 0)
            self.assertIn("not stopped", out)

    def test_doctor_fails_while_stopped(self):
        before, _, _ = run_cli("doctor", "--format", "json")
        run_cli("stop", "--reason", "the docs server changed")
        code, out, _ = run_cli("doctor")
        self.assertEqual(code, 1)
        self.assertIn("[fail] agent-sentinel is stopped (the docs server changed)", out)
        self.assertIn("run agent-sentinel resume", out)
        code, out, _ = run_cli("doctor", "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["stopped"]["level"], "fail")
        code, out, _ = run_cli("doctor", "--format", "sarif")
        rules = [result["ruleId"] for run in json.loads(out)["runs"] for result in run["results"]]
        self.assertIn("doctor.stopped", rules)
        self.stop_file().unlink()
        code, out, _ = run_cli("doctor", "--format", "json")
        self.assertEqual(code, before)
        self.assertIsNone(json.loads(out)["stopped"])

    def test_the_agent_may_stop_but_not_resume(self):
        self.assertEqual([f.kind for f in read_command("agent-sentinel resume").findings], ["config_write"])
        self.assertEqual(read_command("agent-sentinel stop --reason x").findings, ())
        self.assertIn("config_write", [f.kind for f in read_command("rm ~/.agent-sentinel/STOP").findings])


class TheHookStops(IsolatedHomeTest):
    """The Claude Code hook, run as Claude Code runs it: a new process for the event."""

    def run_hook(self, environment):
        policy = self.folder / "policy.json"
        policy.write_text(json.dumps(templates.template("claude-code")), encoding="utf-8")
        event = {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Read", "tool_use_id": "t1",
                 "cwd": str(self.project), "transcript_path": str(self.folder / "t.jsonl"),
                 "permission_mode": "default", "tool_input": {"file_path": str(self.project / "notes.txt")}}
        command = [sys.executable, "-m", "agent_sentinel", "hook", "claude-code", "--policy", str(policy),
                   "--audit", str(self.folder / "audit.jsonl"), "--state-dir", str(self.folder / "state")]
        done = subprocess.run(command, input=json.dumps(event).encode("utf-8"), capture_output=True, timeout=120,
                              env=environment, cwd=str(self.project))
        return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")

    def test_a_call_is_refused_while_stopped_and_allowed_after(self):
        environment = {**os.environ, "AGENT_SENTINEL_HOME": str(self.folder / "as-home"),
                       "PYTHONPATH": str(ROOT)}
        status, out, err = self.run_hook(environment)
        self.assertEqual(status, 0, err)
        self.assertNotIn('"deny"', out)
        stop = self.folder / "as-home" / "STOP"
        stop.parent.mkdir()
        stop.write_text("incident\n", encoding="utf-8")
        status, out, err = self.run_hook(environment)
        self.assertEqual(status, 0, err)
        answer = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(answer["permissionDecision"], "deny")
        self.assertIn("has been stopped", answer["permissionDecisionReason"])
        stop.unlink()
        status, out, err = self.run_hook(environment)
        self.assertEqual(status, 0, err)
        self.assertNotIn('"deny"', out)


if __name__ == "__main__":
    unittest.main()
