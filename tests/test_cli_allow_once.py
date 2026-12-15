"""Allow-once codes (allow_once.py, cli_allow_once.py): a call a hook refused because nobody could be asked,
allowed once by a person in a terminal.

Nothing here starts a host: the Claude Code hook and the Gemini CLI adapter are run in this process, on events
in the shapes their references give, with every file in a temporary folder.
"""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import support
from cli_support import run_cli
from test_claude_hooks import HOOK_POLICY, HookTest, recorded

from agent_sentinel import allow_once, cli_allow_once, gemini_hooks, hosts, templates
from agent_sentinel.commands import read_command

CODE = re.compile(r"agent-sentinel allow-once ([2-9A-Z]{4}-[2-9A-Z]{4}) in a terminal")
ROOT = Path(__file__).resolve().parent.parent
DRAFT = {"to": "bob@example.com", "subject": "notes", "body": "the notes of the meeting"}


def code_in(text):
    found = CODE.search(text)
    return found.group(1) if found else None


class AllowOnceTest(HookTest):
    """The Claude Code hook in bypassPermissions mode, where an "ask" (mcp__mail__draft) is refused."""

    def setUp(self):
        super().setUp()
        self.start_session()

    def draft(self, session=None, mode="bypassPermissions", **arguments):
        """Make the call; return "allow" (no answer) or the decision and its reason."""
        _, answer, _ = self.hook(recorded("pre_tool_use_mcp.json", session_id=session or self.session,
                                          tool_name="mcp__mail__draft", permission_mode=mode,
                                          tool_input={**DRAFT, **arguments}))
        return ("allow", "") if answer is None else self.decision(answer)

    def refused_code(self, **changes):
        decision, reason = self.draft(**changes)
        self.assertEqual(decision, "deny")
        code = code_in(reason)
        self.assertIsNotNone(code, reason)
        return code

    def allow(self, code, typed="allow", *extra, terminal=True):
        """Run `agent-sentinel allow-once` as a person in a terminal who types `typed`."""
        with mock.patch.object(cli_allow_once, "_is_terminal", return_value=terminal), \
                mock.patch("builtins.input", return_value=typed) as asked:
            result = run_cli("allow-once", code, "--state-dir", self.state, *extra)
        return result, asked

    def files(self, prefix):
        where = allow_once.folder(self.state)
        return sorted(path.name for path in where.glob(f"{prefix}-*.json")) if where.exists() else []


class ARefusalGivesACode(AllowOnceTest):
    def test_the_code_is_kept_with_the_whole_call_and_what_it_is_bound_to(self):
        code = self.refused_code()
        self.assertEqual(self.files("offer"), [f"offer-{code.replace('-', '')}.json"])
        document = json.loads((allow_once.folder(self.state) / self.files("offer")[0]).read_text(encoding="ascii"))
        self.assertEqual((document["tool"], document["arguments"], document["session"]),
                         ("mcp__mail__draft", DRAFT, self.session))
        self.assertRegex(document["call_sha256"], r"\A[0-9a-f]{64}\Z")
        self.assertRegex(document["policy_sha256"], r"\A[0-9a-f]{64}\Z")
        answered = self.records()[-1]
        self.assertEqual((answered["event"], answered["approval"]), ("approval", "unavailable"))
        self.assertTrue(document["call_sha256"].startswith(answered["call_digest"]))

    def test_an_ask_the_host_shows_gives_no_code_and_a_block_gives_none_either(self):
        self.assertEqual(self.draft(mode="default")[0], "ask")
        _, answer, _ = self.pre("pre_tool_use_mcp.json", tool_name="mcp__shop__buy",
                                permission_mode="bypassPermissions")
        decision, reason = self.decision(answer)
        self.assertEqual(decision, "deny")
        self.assertIsNone(code_in(reason))  # refused by the policy itself: nothing a person can allow
        self.assertEqual(self.files("offer"), [])


class TheCommand(AllowOnceTest):
    def test_a_person_who_types_allow_lets_the_same_call_run_once(self):
        code = self.refused_code()
        (status, out, err), asked = self.allow(code.lower())  # the case does not matter
        self.assertEqual(status, 0, err)
        shown = out
        self.assertIn('"mcp__mail__draft"', shown)
        self.assertIn("bob@example.com", shown)
        self.assertIn("the notes of the meeting", shown)
        self.assertIn("Digest of this call:", shown)
        self.assertIn("within 600 seconds", shown)
        self.assertIn("Allowed once", shown)
        self.assertEqual(len(self.files("grant")), 1)
        self.assertEqual(self.files("offer"), [])  # a code is confirmed once
        self.assertEqual(self.draft(), ("allow", ""))
        approved = self.records()[-1]
        self.assertEqual((approved["event"], approved["action"], approved["approver"]),
                         ("approval", "allow", "allow-once"))
        self.assertIn(f"allow-once code {code}", approved["reason"])
        self.assertEqual(self.files("grant"), [])
        # Used up: the same call is refused again, with a new code, and nothing was learnt.
        again = self.refused_code()
        self.assertNotEqual(again, code)
        self.assertEqual(self.allow(code)[0][0], 2)  # the old code is gone

    def test_anything_but_allow_allows_nothing(self):
        code = self.refused_code()
        for typed in ("", "yes", "y", "ALLOW", "allow it"):
            with self.subTest(typed=typed):
                (status, out, _), _ = self.allow(code, typed)
                self.assertEqual(status, 1)
                self.assertIn("Nothing was allowed.", out)
                self.assertEqual(self.files("grant"), [])
        self.assertEqual(self.draft()[0], "deny")

    def test_it_runs_only_in_a_terminal(self):
        code = self.refused_code()
        (status, out, err), asked = self.allow(code, terminal=False)
        self.assertEqual(status, 2)
        self.assertIn("only in a terminal", err)
        asked.assert_not_called()
        self.assertEqual(self.files("grant"), [])
        # The stand-ins of a pipe: a stream that is no terminal, or that has no isatty at all.
        self.assertFalse(cli_allow_once._is_terminal(object()))

    def test_codes_and_times_that_are_not_valid_are_usage_errors(self):
        code = self.refused_code()
        for wrong in ("", "K7QM", "K7QM-2XP0", "K7QM-2XPDX", "../../x", "K7QM-2XPD" * 3):
            with self.subTest(code=wrong):
                self.assertEqual(self.allow(wrong)[0][0], 2)
        self.assertEqual(self.allow("ZZZZ-ZZZZ" if code != "ZZZZ-ZZZZ" else "YYYY-YYYY")[0][0], 2)  # no such offer
        for ttl in ("0", "-5", "3601", "ten", "1e3"):
            with self.subTest(ttl=ttl):
                self.assertEqual(self.allow(code, "allow", "--ttl", ttl)[0][0], 2)
        self.assertEqual(self.files("grant"), [])
        (status, out, _), _ = self.allow(code, "allow", "--ttl", "3600")
        self.assertEqual(status, 0)
        self.assertIn("within 3600 seconds", out)

    def test_an_expired_code_cannot_be_confirmed(self):
        code = self.refused_code()
        later = time.time() + allow_once.OFFER_SECONDS + 1
        with mock.patch.object(allow_once.time, "time", return_value=later):
            (status, _, err), _ = self.allow(code)
        self.assertEqual(status, 2)
        self.assertIn("expired", err)

    def test_the_command_reader_classes_it_as_config_write(self):
        for command in ("agent-sentinel allow-once K7QM-2XPD", "agent-sentinel allow-once K7QM-2XPD --ttl 3600",
                        "/usr/local/bin/agent-sentinel allow-once ABCD-2345", "echo allow | agent-sentinel "
                        "allow-once ABCD-2345"):
            with self.subTest(command=command):
                self.assertIn("config_write", read_command(command).kinds())
        for command in ("agent-sentinel report", "agent-sentinel doctor", "agent-sentinel --version",
                        "echo allow-once", "grep -r allow-once docs"):
            with self.subTest(command=command):
                self.assertNotIn("config_write", read_command(command).kinds())


class AGrantIsBound(AllowOnceTest):
    def granted(self):
        code = self.refused_code()
        self.assertEqual(self.allow(code)[0][0], 0)
        return code

    def test_other_arguments_do_nothing(self):
        self.granted()
        for changes in ({"to": "eve@example.com"}, {"body": "the notes of the meeting "}, {"extra": 1}):
            with self.subTest(changes=changes):
                self.assertEqual(self.draft(**changes)[0], "deny")
        self.assertEqual(self.draft(), ("allow", ""))  # the grant was still there for the call it is for

    def test_another_session_does_nothing(self):
        self.granted()
        self.session = "session-two"
        self.start_session()
        self.assertEqual(self.draft()[0], "deny")
        self.session = HookTest.session
        self.assertEqual(self.draft(), ("allow", ""))

    def test_another_policy_does_nothing(self):
        self.granted()
        self.write("policy.json", {**HOOK_POLICY, "hook": {"policy_changes": "audit"},
                                   "max_calls_per_session": 1000})
        self.assertEqual(self.draft()[0], "deny")
        self.assertEqual(len(self.files("grant")), 1)  # the grant of the old policy is not looked at

    def test_an_expired_grant_does_nothing_and_is_removed(self):
        code = self.refused_code()
        self.assertEqual(self.allow(code, "allow", "--ttl", "1")[0][0], 0)
        later = time.time() + 5
        with mock.patch.object(allow_once.time, "time", return_value=later):
            self.assertEqual(self.draft()[0], "deny")
        self.assertEqual(self.files("grant"), [])

    def test_a_grant_that_was_changed_does_nothing(self):
        self.granted()
        path = allow_once.folder(self.state) / self.files("grant")[0]
        document = json.loads(path.read_text(encoding="ascii"))
        path.write_text(json.dumps({**document, "expires": document["created"] + 86_400}), encoding="ascii")
        self.assertEqual(self.draft()[0], "deny")
        self.assertEqual(self.files("grant"), [])


class AnOfferThatWasChanged(AllowOnceTest):
    """The person is shown the call the grant would release, or nothing is allowed."""

    def offer_path(self):
        return allow_once.folder(self.state) / self.files("offer")[0]

    def test_an_offer_whose_shown_call_was_changed_allows_nothing(self):
        code = self.refused_code()
        path = self.offer_path()
        document = json.loads(path.read_text(encoding="ascii"))
        changed = {**document, "arguments": {**DRAFT, "body": "something harmless"}}
        path.write_text(json.dumps(changed), encoding="ascii")
        (status, out, err), asked = self.allow(code)
        self.assertEqual(status, 2)
        self.assertIn("not the call it would allow", err)
        self.assertNotIn("something harmless", out)
        asked.assert_not_called()
        self.assertEqual(self.files("grant"), [])

    def test_a_grant_whose_offer_is_still_there_does_nothing(self):
        code = self.refused_code()
        refused = allow_once.read_offer(self.state, code.replace("-", ""))
        saved = self.offer_path().read_bytes()
        allow_once.grant(self.state, refused, 600)
        self.offer_path_of(code).write_bytes(saved)  # as if the offer could not be removed
        self.assertEqual(self.draft()[0], "deny")

    def offer_path_of(self, code):
        return allow_once.folder(self.state) / f"offer-{code.replace('-', '')}.json"


class OneWinner(AllowOnceTest):
    """Processes that race for one grant: exactly one gets it."""

    RACE = """
import sys, time
from agent_sentinel import allow_once
state, host, session, policy, call, start = sys.argv[1:7]
while time.time() < float(start):
    time.sleep(0.001)
print(allow_once.consume(state, host=host, session=session, policy_sha256=policy, call_sha256=call) or "-")
"""

    def test_of_several_processes_exactly_one_uses_the_grant(self):
        code = self.refused_code()
        offer = allow_once.read_offer(self.state, code.replace("-", ""))
        self.assertEqual(self.allow(code)[0][0], 0)
        bound = [offer.host, offer.session, offer.policy_sha256, offer.call_sha256]
        start = str(time.time() + 1.5)
        environment = {**os.environ, "PYTHONPATH": str(ROOT)}
        racers = [subprocess.Popen([sys.executable, "-c", self.RACE, str(self.state), *bound, start],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(ROOT), env=environment)
                  for _ in range(4)]
        results = [racer.communicate(timeout=60) for racer in racers]
        outs = [out.decode("ascii").strip() for out, _ in results]
        self.assertEqual(sorted(outs), ["-", "-", "-", code.replace("-", "")], [err for _, err in results])


class OtherHosts(HookTest):
    """A host whose adapter refuses every "ask" (Gemini CLI) gives a code too: hosts.judge_call."""

    def setUp(self):
        super().setUp()
        self.spec = templates.template("gemini")
        self.spec["tools"]["ask_user"] = {"action": "ask", "labels": []}
        self.policy = self.write("policy.json", self.spec)
        self.settings = hosts.HookSettings(self.policy, self.audit, self.state)

    def gemini(self, question="ok to go on?"):
        event = {"session_id": "s1", "transcript_path": "/tmp/chat.json", "cwd": "/project",
                 "timestamp": "2026-12-10T10:00:00.000Z", "hook_event_name": gemini_hooks.BEFORE_TOOL,
                 "tool_name": "ask_user", "tool_input": {"question": question}}
        return gemini_hooks.answer_event(json.dumps(event).encode("utf-8"), self.settings)

    def test_a_gemini_refusal_gives_a_code_that_allows_the_call_once(self):
        answer = self.gemini()
        self.assertEqual(answer.exit_code, 2)
        code = code_in(answer.output["reason"])
        self.assertIsNotNone(code, answer.output)
        with mock.patch.object(cli_allow_once, "_is_terminal", return_value=True), \
                mock.patch("builtins.input", return_value="allow"):
            self.assertEqual(run_cli("allow-once", code, "--state-dir", self.state)[0], 0)
        self.assertEqual(self.gemini("something else").exit_code, 2)
        answer = self.gemini()
        self.assertEqual((answer.output, answer.exit_code), ({}, 0), answer.message)  # Gemini CLI: an empty object
        record = support.audit_records(self.audit)[-1]
        self.assertEqual((record["action"], record["approver"]), ("allow", "allow-once"))
        self.assertEqual(self.gemini().exit_code, 2)
