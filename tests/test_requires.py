"""tools.NAME.requires (0.40): a call needs an earlier call of another tool that succeeded, on the same values.

A call of upload_file(path=a) is refused under requires.missing unless the
session has a call of scan_file(path=a) that succeeded, recently enough, with
no reset_by tool called on the same value since. Only keyed hashes of the
compared values are kept in the session.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (puts the project folder on sys.path)
from cli_support import TempFolderTest, run_cli
from agent_sentinel import Firewall, Policy, claude_hooks, fix_hints
from agent_sentinel.policy import RULE_REQUIRES, PolicyError, Requirement
from agent_sentinel.session import (
    MAX_DONE, FileSessionStore, MemorySessionStore, SessionState, has_done, record_done, reset_done,
)

RULE = {"action": "allow", "requires": [{"tool": "scan_file", "same_args": ["path"], "reset_by": ["write_*"]}]}


def policy(rule=None, **more):
    return Policy.from_dict({"default": "allow", "tools": {"upload_file": rule or RULE}, **more})


class Setting(unittest.TestCase):
    def test_reads_an_entry_and_its_defaults(self):
        (requirement,) = policy().requirements_for("upload_file")
        self.assertEqual(requirement, Requirement("scan_file", ("path",), 3600, ("write_*",)))
        self.assertEqual(policy().required_args("scan_file"), frozenset({"path"}))
        self.assertTrue(policy().resets_requirements("write_file"))
        self.assertFalse(policy().resets_requirements("read_file"))
        self.assertIn("requires", policy().describe_rule(RULE_REQUIRES))

    def test_refuses_what_it_cannot_read(self):
        for bad in ([], {}, [{"tool": "scan_file"}], [{"same_args": ["path"]}], [{"tool": "scan_*", "same_args": ["p"]}],
                    [{"tool": "scan_file", "same_args": []}], [{"tool": "scan_file", "same_args": ["p", "p"]}],
                    [{"tool": "scan_file", "same_args": ["p"], "within_seconds": 0}],
                    [{"tool": "scan_file", "same_args": ["p"], "reset_by": "write_file"}],
                    [{"tool": "scan_file", "same_args": ["p"], "other": 1}]):
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                policy({"action": "allow", "requires": bad})


class TheState(unittest.TestCase):
    def test_only_keyed_hashes_are_kept_and_the_oldest_go(self):
        state = SessionState()
        record_done(state, "scan_file", {"path": "/srv/secret-report.pdf"}, 100)
        self.assertNotIn("secret-report", json.dumps(state.as_json()))
        self.assertNotIn("scan_file", json.dumps(state.as_json()))
        self.assertTrue(has_done(state, "scan_file", {"path": "/srv/secret-report.pdf"}, 100))
        self.assertFalse(has_done(state, "scan_file", {"path": "/srv/secret-report.pdf"}, 101))
        self.assertFalse(has_done(state, "scan_file", {"path": "/srv/other.pdf"}, 0))
        self.assertFalse(has_done(state, "lint_file", {"path": "/srv/secret-report.pdf"}, 0))
        for n in range(MAX_DONE + 5):
            record_done(state, "scan_file", {"path": f"f{n}"}, 200)
        self.assertEqual(len(state.done), MAX_DONE)
        self.assertIsNone(state.problem())
        self.assertEqual(reset_done(state, ["f68", "nothing"]), 1)

    def test_a_tampered_list_is_refused(self):
        for done in ("x", [["zz", 1, {"path": "0" * 16}]], [["0" * 16, -1, {"path": "0" * 16}]],
                     [["0" * 16, 1, {}]], [["0" * 16, 1, {"path": "nothex"}]]):
            with self.subTest(done=done):
                self.assertIsNotNone(SessionState(provenance_key="0" * 32, done=done).problem())


class Decisions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = Path(tmp.name) / "audit.jsonl"

    def firewall(self, the_policy=None, **options):
        return Firewall(the_policy or policy(), audit_path=self.audit, **options)

    def test_scan_then_upload_the_same_file(self):
        firewall = self.firewall()
        refused = firewall.check_call("upload_file", {"path": "a"})
        self.assertEqual((refused.allowed, refused.rule), (False, RULE_REQUIRES))
        firewall.check_call("scan_file", {"path": "a"})
        firewall.note_done("scan_file", {"path": "a"})
        self.assertTrue(firewall.check_call("upload_file", {"path": "a"}).allowed)
        self.assertEqual(firewall.check_call("upload_file", {"path": "b"}).rule, RULE_REQUIRES)
        reason = json.loads(self.audit.read_text(encoding="utf-8").splitlines()[-1])["reason"]
        self.assertIn("an earlier call of 'scan_file' that succeeded, with the same 'path'", reason)

    def test_a_write_in_between_resets_it_and_another_call_does_not(self):
        firewall = self.firewall()
        firewall.note_done("scan_file", {"path": "a"})
        firewall.check_call("read_file", {"path": "a"})
        self.assertTrue(firewall.check_call("upload_file", {"path": "a"}).allowed)
        firewall.check_call("write_file", {"path": "a", "text": "new"})
        self.assertEqual(firewall.check_call("upload_file", {"path": "a"}).rule, RULE_REQUIRES)

    def test_too_long_ago(self):
        firewall = self.firewall(policy({"action": "allow", "requires": [
            {"tool": "scan_file", "same_args": ["path"], "within_seconds": 60}]}))
        with mock.patch("agent_sentinel.firewall.time.time", return_value=1_000_000):
            firewall.note_done("scan_file", {"path": "a"})
        with mock.patch("agent_sentinel.firewall.time.time", return_value=1_000_061):
            self.assertEqual(firewall.check_call("upload_file", {"path": "a"}).rule, RULE_REQUIRES)
        with mock.patch("agent_sentinel.firewall.time.time", return_value=1_000_060):
            self.assertTrue(firewall.check_call("upload_file", {"path": "a"}).allowed)

    def test_an_argument_that_is_missing_or_not_text_is_refused(self):
        firewall = self.firewall()
        firewall.note_done("scan_file", {"path": "a"})
        for args in ({}, {"path": 7}, {"path": ["a"]}):
            with self.subTest(args=args):
                self.assertEqual(firewall.check_call("upload_file", args).rule, RULE_REQUIRES)

    def test_a_blocked_or_asked_rule_stays_as_it_is_and_monitor_mode_only_logs(self):
        blocked = self.firewall(policy({"action": "block", "requires": RULE["requires"]}))
        self.assertEqual(blocked.check_call("upload_file", {"path": "a"}).rule, "tools.upload_file")
        watching = self.firewall(monitor=True)
        decision = watching.check_call("upload_file", {"path": "a"})
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.rule, RULE_REQUIRES)

    def test_run_records_a_call_that_returned(self):
        firewall = self.firewall()
        firewall.run("scan_file", {"path": "a"}, lambda path: "clean")
        self.assertTrue(firewall.check_call("upload_file", {"path": "a"}).allowed)

    def test_the_hook_store_keeps_it_between_processes(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, ignore_errors=True))

        def firewall():
            store = FileSessionStore(folder, "s1")
            return Firewall(policy(), audit_path=self.audit, session_store=store), store

        first, store = firewall()
        store.begin()
        first.note_done("scan_file", {"path": "a"})
        self.assertTrue(firewall()[0].check_call("upload_file", {"path": "a"}).allowed)

    def test_a_store_that_cannot_be_read_refuses(self):
        store = MemorySessionStore()
        firewall = self.firewall(session_store=store)
        with mock.patch.object(store, "read_state", side_effect=__import__(
                "agent_sentinel.session", fromlist=["SessionStateError"]).SessionStateError("broken")):
            self.assertEqual(firewall.check_call("upload_file", {"path": "a"}).rule, RULE_REQUIRES)


class FailedCalls(unittest.TestCase):
    def test_what_counts_as_failed(self):
        for response in ({"isError": True}, {"success": False}, {"error": "denied"}, {"exit_code": 2},
                         {"exitCode": 1}, {"interrupted": True}):
            with self.subTest(response=response):
                self.assertTrue(claude_hooks.looks_failed(response))
        for response in ("text", {"stdout": "ok", "exit_code": 0}, {"error": ""}, {"success": True}, [1]):
            with self.subTest(response=response):
                self.assertFalse(claude_hooks.looks_failed(response))


class Hints(unittest.TestCase):
    def test_protective_with_no_draft(self):
        rule = fix_hints.classify(RULE_REQUIRES)
        self.assertEqual(rule.kind, "requires")
        self.assertIn("requires", fix_hints.PROTECTIVE_KINDS)
        self.assertIsNotNone(fix_hints.no_draft_reason(rule))


class InTheProxy(unittest.TestCase):
    def test_a_reply_that_is_no_error_counts_and_an_error_does_not(self):
        from test_integration import proxy_with
        from test_proxy import call, text_result

        harness = proxy_with({"default": "allow", "tools": {"upload_file": RULE}})
        self.addCleanup(harness.folder.cleanup)
        failed = {"content": [{"type": "text", "text": "the scanner is down"}], "isError": True}
        harness.round_trip(call(1, "scan_file", {"path": "a"}), failed)
        harness.from_client(call(2, "upload_file", {"path": "a"}))
        self.assertEqual(harness.sent_to_server(), [])  # refused: never called
        self.assertIn("not permitted", json.dumps(harness.sent_to_client()))
        harness.round_trip(call(3, "scan_file", {"path": "a"}), text_result("clean"))
        sent = harness.round_trip(call(4, "upload_file", {"path": "a"}), text_result("sent"))
        self.assertEqual(sent["result"]["content"][0]["text"], "sent")


class InTheCheckCommand(TempFolderTest):
    def test_check_with_a_history(self):
        rules = self.write("p.json", {"default": "allow", "tools": {"upload_file": RULE}})
        scanned = self.write("h.json", [{"result": "scan_file", "args": {"path": "a"}, "content": "clean"}])
        failed = self.write("f.json", [{"result": "scan_file", "args": {"path": "a"},
                                        "content": {"isError": True, "content": []}}])
        self.assertEqual(run_cli("check", rules, "upload_file", "path=a", "--history", scanned)[0], 0)
        code, out, _ = run_cli("check", rules, "upload_file", "path=b", "--history", scanned)
        self.assertEqual(code, 1, out)
        self.assertIn("requires.missing", out)
        self.assertEqual(run_cli("check", rules, "upload_file", "path=a", "--history", failed)[0], 1)


if __name__ == "__main__":
    unittest.main()
