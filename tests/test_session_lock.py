"""The session lock (limits.lock_session_after) and decoy files (secrets.decoy_paths), 0.37.

After the refusals the policy names (by default the secret guard and the flow
rules), a session refuses its calls to a sink (or all its calls) under the
rule session.locked, in monitor mode too, until a person runs
`agent-sentinel resume --session ID` in a terminal. A call that names a decoy
file is refused under secrets.decoy, which counts toward the lock.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (puts the project folder on sys.path)
from cli_support import IsolatedHomeTest, run_cli
from agent_sentinel import Firewall, Policy, cli_resume, home, templates
from agent_sentinel.policy import LockRule, PolicyError
from agent_sentinel.session import FILE_VERSION, FileSessionStore, MemorySessionStore, SessionState

TOKEN = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0" + "P1o2N3m4L5k6J7i8"
TOOLS = {"send": {"action": "allow", "labels": ["sink"]}, "read": {"action": "allow"}}


def policy(lock=None, **more):
    limits = {} if lock is None else {"lock_session_after": lock}
    return Policy.from_dict({"default": "allow", "tools": TOOLS, "limits": limits, **more})


class Records:
    def records(self):
        return [json.loads(line) for line in self.audit.read_text(encoding="utf-8").splitlines()]


class TheLock(Records, unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = Path(tmp.name) / "audit.jsonl"

    def firewall(self, the_policy, **options):
        return Firewall(the_policy, audit_path=self.audit, **options)

    def test_off_by_default(self):
        firewall = self.firewall(policy())
        self.assertFalse(firewall.check_call("send", {"text": TOKEN}).allowed)
        self.assertTrue(firewall.check_call("send", {"text": "hello"}).allowed)

    def test_a_refused_secret_locks_the_sinks_and_only_them(self):
        firewall = self.firewall(policy({}))
        self.assertTrue(firewall.check_call("send", {"text": "hello"}).allowed)
        self.assertEqual(firewall.check_call("send", {"text": TOKEN}).rule, "secrets")
        locked = firewall.check_call("send", {"text": "hello"})
        self.assertEqual((locked.allowed, locked.rule), (False, "session.locked"))
        self.assertIn("was locked", locked.public_reason)
        self.assertNotIn("resume", locked.public_reason)  # the agent is not told how to lift it
        self.assertTrue(firewall.check_call("read", {"path": "notes.txt"}).allowed)
        notes = [record for record in self.records() if record.get("event") == "session_locked"]
        self.assertEqual(len(notes), 1)
        self.assertIn(f"resume --session {firewall.session_id}", notes[0]["reason"])
        # The note comes after the record of the call that locked the session.
        events = [(record.get("event"), record.get("rule")) for record in self.records()]
        self.assertLess(events.index(("call", "secrets")), events.index(("session_locked", None)))

    def test_scope_all_count_and_rules(self):
        firewall = self.firewall(policy({"rules": ["secrets*"], "count": 2, "scope": "all"}))
        firewall.check_call("send", {"text": TOKEN})
        self.assertTrue(firewall.check_call("read", {"path": "a"}).allowed)  # one refusal of two
        firewall.check_call("send", {"text": TOKEN})
        self.assertEqual(firewall.check_call("read", {"path": "a"}).rule, "session.locked")
        other = self.firewall(policy({"rules": ["flows*"]}))
        other.check_call("send", {"text": TOKEN})  # the secret guard is not among its rules
        self.assertTrue(other.check_call("send", {"text": "hello"}).allowed)

    def test_a_policy_block_is_not_counted_unless_named(self):
        the_policy = Policy.from_dict({"default": "block", "tools": TOOLS,
                                       "limits": {"lock_session_after": {"rules": ["secrets*"]}}})
        firewall = self.firewall(the_policy)
        self.assertEqual(firewall.check_call("unknown_tool", {}).rule, "default")
        self.assertTrue(firewall.check_call("send", {"text": "hello"}).allowed)

    def test_monitor_mode_does_not_count_but_a_lock_holds_in_it(self):
        store = MemorySessionStore()
        monitor = self.firewall(policy({}), monitor=True, session_store=store)
        self.assertTrue(monitor.check_call("send", {"text": TOKEN}).allowed)  # would_block, not counted
        self.assertTrue(monitor.check_call("send", {"text": "hello"}).allowed)
        store.update_state(lambda state: setattr(state, "locked", "secrets"))
        self.assertEqual(monitor.check_call("send", {"text": "hello"}).rule, "session.locked")

    def test_a_flow_refusal_locks_too(self):
        the_policy = Policy.from_dict({
            "default": "allow", "tools": {**TOOLS, "fetch": {"action": "allow", "labels": ["untrusted"]}},
            "flows": [{"after": ["untrusted"], "then": "sink", "action": "block"}],
            "limits": {"lock_session_after": {}}})
        firewall = self.firewall(the_policy)
        firewall.mark_delivered("fetch")
        self.assertEqual(firewall.check_call("send", {"text": "hello"}).rule, "flows[0]")
        state = firewall.session_store.read_state()
        self.assertEqual((state.strikes, state.locked), (1, "flows[0]"))

    def test_the_setting_is_checked(self):
        for bad in ({"rules": []}, {"rules": ["*"]}, {"rules": ["**"]}, {"count": 0}, {"count": True},
                    {"scope": "sink"}, {"other": 1}, {"rules": "secrets*"}):
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                policy(bad)
        self.assertIsNone(policy(None).lock_session_after)
        self.assertEqual(policy({}).lock_session_after, LockRule())
        self.assertTrue(LockRule(("secrets*",)).counts("secrets.decoy"))
        self.assertFalse(LockRule(("secrets*",)).counts("default"))

    def test_the_strict_templates_lock_and_the_others_do_not(self):
        for name in ("strict", "claude-code-strict"):
            self.assertIsNotNone(Policy.from_dict(templates.template(name)).lock_session_after, name)
        for name in ("starter", "claude-code"):
            self.assertIsNone(Policy.from_dict(templates.template(name)).lock_session_after, name)


class Decoys(Records, unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = Path(tmp.name) / "audit.jsonl"

    def firewall(self, **more):
        secrets = {"decoy_paths": ["~/.aws/credentials-old.ini", "C:\\Keys\\prod-*.pem"]}
        return Firewall(policy(secrets=secrets, **more), audit_path=self.audit)

    def test_a_call_that_names_a_decoy_is_refused_as_a_secret_is(self):
        firewall = self.firewall()
        for args in ({"path": "/home/u/.aws/credentials-old.ini"}, {"command": "cat ~/.aws/CREDENTIALS-OLD.INI"},
                     {"command": "type C:\\Users\\u\\.aws\\credentials-old.ini|more"},
                     {"file": "backup/prod-eu.pem"}, {"nested": [{"x": "'credentials-old.ini'"}]}):
            with self.subTest(args=args):
                decision = firewall.check_call("read", args)
                self.assertEqual((decision.allowed, decision.rule), (False, "secrets.decoy"))
                self.assertTrue(decision.public_reason.startswith("the call contains what looks like a secret"))
                self.assertNotIn("decoy", decision.public_reason)

    def test_other_names_pass(self):
        firewall = self.firewall()
        for args in ({"path": "~/.aws/credentials"}, {"path": "credentials-old.ini.txt"},
                     {"command": "ls ~/.aws"}, {"file": "prod.pem"}, {"text": "credentials old ini"}):
            with self.subTest(args=args):
                self.assertTrue(firewall.check_call("read", args).allowed)

    def test_a_decoy_counts_toward_the_lock(self):
        firewall = self.firewall(limits={"lock_session_after": {}})
        self.assertEqual(firewall.check_call("read", {"path": "credentials-old.ini"}).rule, "secrets.decoy")
        self.assertEqual(firewall.check_call("send", {"text": "hello"}).rule, "session.locked")

    def test_the_list_is_checked_and_never_echoed(self):
        for bad in (["a.ini"], ["*****x"], [" credentials-old.ini"], ["x" * 301], "credentials-old.ini",
                    ["ok-name.ini"] * 65):
            with self.subTest(bad=bad), self.assertRaises(PolicyError) as caught:
                Policy.from_dict({"secrets": {"decoy_paths": bad}})
            if isinstance(bad, list) and bad and len(bad[0]) < 50:
                self.assertNotIn(bad[0].strip(), str(caught.exception))


class TheHookSessionAndResume(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        self.state = home.hook_state_folder(home.home_folder())
        self.state.mkdir(parents=True, exist_ok=True)
        self.audit = self.folder / "audit.jsonl"

    def firewall(self, session_id="session-1"):
        store = FileSessionStore(self.state, session_id)
        return Firewall(policy({}), audit_path=self.audit, session_id=session_id, session_store=store), store

    def test_the_lock_is_kept_in_the_session_file_and_resume_lifts_it(self):
        firewall, store = self.firewall()
        store.begin()
        firewall.check_call("send", {"text": TOKEN})
        again, _ = self.firewall()  # the next hook process
        self.assertEqual(again.check_call("send", {"text": "hello"}).rule, "session.locked")
        document = json.loads(store.path.read_text(encoding="ascii"))
        self.assertEqual((document["version"], document["strikes"], document["locked"]), (FILE_VERSION, 1, "secrets"))
        with mock.patch.object(cli_resume, "_is_terminal", return_value=True):
            code, out, _ = run_cli("resume", "--session", "session-1", stdin=b"no\n")
            self.assertEqual(code, 1)
            self.assertIn("refused by secrets", out)
            self.assertEqual(again.check_call("send", {"text": "hello"}).rule, "session.locked")
            code, out, _ = run_cli("resume", "--session", "session-1", stdin=b"resume\n")
            self.assertEqual(code, 0, out)
            self.assertIn("Unlocked", out)
            self.assertTrue(again.check_call("send", {"text": "hello"}).allowed)
            code, out, _ = run_cli("resume", "--session", "session-1", stdin=b"resume\n")
            self.assertEqual(code, 0)
            self.assertIn("is not locked", out)
            code, out, _ = run_cli("resume", "--session", "no-such-session")
            self.assertEqual(code, 0)
            self.assertIn("nothing to unlock", out)
        self.assertEqual(json.loads(store.path.read_text(encoding="ascii"))["strikes"], 0)

    def test_resume_of_a_session_runs_only_in_a_terminal(self):
        code, _, err = run_cli("resume", "--session", "session-1", stdin=b"resume\n")
        self.assertEqual(code, 2)
        self.assertIn("only in a terminal", err)

    def test_a_lock_that_cannot_be_read_refuses(self):
        firewall, store = self.firewall("never-begun")  # no SessionStart: the file is missing
        decision = firewall.check_call("read", {"path": "a"})
        self.assertEqual((decision.allowed, decision.rule), (False, "session"))

    def test_a_file_of_version_5_is_read_as_not_locked(self):
        firewall, store = self.firewall()
        store.begin()
        document = json.loads(store.path.read_text(encoding="ascii"))
        older = {key: value for key, value in document.items() if key not in ("strikes", "locked", "done")}
        store.path.write_text(json.dumps({**older, "version": 5}), encoding="ascii")
        self.assertTrue(self.firewall()[0].check_call("send", {"text": "hello"}).allowed)

    def test_a_damaged_lock_is_refused_by_the_state_check(self):
        for strikes, locked in ((-1, ""), (True, ""), (0, 7), (0, "x" * 201), (0, "a\nb")):
            with self.subTest(strikes=strikes, locked=locked):
                self.assertIsNotNone(SessionState(strikes=strikes, locked=locked).problem())


if __name__ == "__main__":
    unittest.main()
