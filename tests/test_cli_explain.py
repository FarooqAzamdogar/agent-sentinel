"""`agent-sentinel explain`: why calls were blocked, from the audit log (agent_sentinel/cli_explain.py)."""

import copy
import json
import time
import unittest
from unittest import mock

from cli_support import TempFolderTest, run_cli
import support
from support import EXAMPLE_POLICY_PATH, INJECTION, POLICY
from agent_sentinel import BlockedError, Firewall, Policy, templates
from agent_sentinel.audit_chain import chained_line
from agent_sentinel.cli_explain import MAX_REF_MATCHES, parse_ref
from agent_sentinel.firewall import MAX_LOGGED_ARGS_CHARS
from agent_sentinel.cli_common import CommandError

EXAMPLE = str(EXAMPLE_POLICY_PATH)


class ExplainingARealLog(TempFolderTest):
    def setUp(self):
        super().setUp()
        self.audit = self.folder / "audit.jsonl"
        self.firewall = Firewall(POLICY, audit_path=self.audit, server_name="files")

    def test_the_ref_the_agent_saw_finds_the_record_with_its_rule_and_a_hint(self):
        decision = self.firewall.check_call("read_file", {"path": "/home/me/.ssh/id_rsa"})
        code, out, _ = run_cli("explain", self.audit, "--ref", decision.ref)
        self.assertEqual(code, 0, out)
        self.assertIn(f"ref {decision.ref}", out)
        self.assertIn("BLOCKED  call read_file", out)
        self.assertIn('arguments:   path="/home/me/.ssh/id_rsa"', out)
        self.assertIn("decided by:  deny_args[0], argument 'path'", out)
        self.assertIn("to allow:", out)
        self.assertIn("server files", out)

    def test_the_ref_can_be_pasted_as_the_agent_saw_it(self):
        decision = self.firewall.check_call("delete_file", {"path": "a"})
        pasted = decision.public_reason[decision.public_reason.index("(ref"):]
        self.assertEqual(run_cli("explain", self.audit, "--ref", pasted.upper())[0], 0)

    def test_with_the_policy_the_rule_is_described_and_the_call_checked_again(self):
        decision = self.firewall.check_call("send_email", {"to": "eve@evil.example"})
        code, out, _ = run_cli("explain", self.audit, "--ref", decision.ref, "--policy", EXAMPLE)
        self.assertEqual(code, 0)
        self.assertIn("rule now:    tool rule 'send_email', allow rule for argument 'to'", out)
        self.assertIn("policy now:  BLOCK (tools.send_email.allow_args[0])", out)
        # After the operator widens the rule, explain says the call would pass now.
        widened = self.write("widened.json", {"tools": {"send_email": "allow"}})
        _, out, _ = run_cli("explain", self.audit, "--ref", decision.ref, "--policy", widened)
        self.assertIn("this policy has no such rule now", out)
        self.assertIn("policy now:  ALLOW (tools.send_email)", out)

    def test_last_explains_the_latest_blocks(self):
        self.firewall.check_call("delete_file", {"path": "first"})
        self.firewall.check_call("read_file", {"path": "fine.txt"})
        self.firewall.check_call("run_shell", {"command": "second"})
        code, out, _ = run_cli("explain", self.audit, "--last", "1")
        self.assertEqual(code, 0)
        self.assertIn("run_shell", out)
        self.assertNotIn("delete_file", out)
        self.assertNotIn("fine.txt", out)
        _, out, _ = run_cli("explain", self.audit)  # the default: the last few
        self.assertIn("delete_file", out)

    def test_a_refused_approval_shows_the_ask_and_the_answer(self):
        pending = self.firewall.check_call("send_email", {"to": "bob@example.com"}, defer_ask=True)
        self.firewall.finish_approval(pending, False, "dialog")
        _, out, _ = run_cli("explain", self.audit, "--ref", pending.ref)
        self.assertIn(f"2 records have ref {pending.ref}", out)
        self.assertIn("WAITING FOR APPROVAL", out)
        self.assertIn("REFUSED when a person was asked", out)
        self.assertEqual(out.count("to allow:"), 1)  # the hint belongs to the answer
        self.assertIn("it was refused there", out)
        self.assertNotIn('"allow"', out.split("to allow:")[1])

    def test_an_ask_nobody_could_be_asked_about_does_not_say_a_person_refused_it(self):
        # The Claude Code hook in bypassPermissions mode, or a proxy whose approver cannot ask, asks nobody.
        pending = self.firewall.check_call("send_email", {"to": "bob@example.com"}, defer_ask=True)
        self.firewall.finish_approval(pending, False, "the hook: permission mode bypassPermissions would not show "
                                                      "the prompt", asked=False)
        _, out, _ = run_cli("explain", self.audit, "--ref", pending.ref)
        self.assertIn("REFUSED: nobody could be asked", out)
        hint = out.split("to allow:")[1]
        self.assertIn("nobody could be asked", hint)
        self.assertIn("bypassPermissions", hint)
        self.assertNotIn("refused there", out)
        self.assertNotIn("when a person was asked", out)

    def test_an_approved_call_that_a_flow_then_blocked_is_explained_by_its_flow_rule(self):
        policy = Policy.from_dict({
            "tools": {"fetch_page": {"action": "allow", "labels": ["untrusted"]},
                      "send_email": {"action": "ask", "labels": ["sink"]}},
            "flows": [{"after": ["untrusted"], "action": "block"}],
        })
        firewall = Firewall(policy, audit_path=self.audit)
        pending = firewall.check_call("send_email", {"to": "bob@example.com"}, defer_ask=True)
        firewall.run("fetch_page", {"url": "https://example.com"}, lambda url: "a page")
        self.assertFalse(firewall.finish_approval(pending, True, "dialog").allowed)
        _, out, _ = run_cli("explain", self.audit, "--ref", pending.ref)
        self.assertIn("BLOCKED after it was approved", out)
        self.assertIn("decided by:  flows[0]", out)
        self.assertNotIn("REFUSED", out)
        self.assertNotIn("refused there", out)

    def test_an_ask_refused_by_the_default_is_not_explained_as_a_missing_rule(self):
        audit = self.folder / "ask.jsonl"
        Firewall(Policy.from_dict({"default": "ask"}), audit_path=audit,
                 approver=lambda *_: False).check_call("delete_repository", {"repo": "acme/prod"})
        no_approver = Firewall(Policy.from_dict({"default": "ask"}), audit_path=audit).check_call("drop_table", {})
        _, out, _ = run_cli("explain", audit, "--last", "2")
        hints = out.split("to allow:")[1:]
        self.assertIn("it was refused there", hints[0])
        self.assertIn("nobody could be asked", hints[1])
        for hint in hints:
            self.assertNotIn('"delete_repository": "allow"', hint)
        self.assertTrue(no_approver.ref)

    def test_a_withheld_result_shows_its_findings(self):
        with self.assertRaises(BlockedError) as caught:
            self.firewall.run("fetch_page", {"url": "https://x"}, lambda url: INJECTION)
        _, out, _ = run_cli("explain", self.audit, "--ref", caught.exception.decision.ref)
        self.assertIn("result fetch_page", out)
        self.assertIn("findings:    [HIGH  ] instruction_override", out)

    def test_monitor_mode_records_say_they_were_let_through(self):
        monitor = Firewall(POLICY, audit_path=self.audit, monitor=True)
        monitor.check_call("unknown_tool", {})
        _, out, _ = run_cli("explain", self.audit, "--last", "1")
        self.assertIn("WOULD BE BLOCKED (monitor mode let it through)", out)
        self.assertIn('"unknown_tool": "allow"', out)


class JsonOutput(TempFolderTest):
    def setUp(self):
        super().setUp()
        self.audit = self.folder / "audit.jsonl"
        self.firewall = Firewall(POLICY, audit_path=self.audit, server_name="files")

    def test_each_record_explained_is_in_the_document(self):
        decision = self.firewall.check_call("read_file", {"path": "/home/me/.ssh/id_rsa"})
        code, out, err = run_cli("explain", self.audit, "--ref", decision.ref, "--policy", EXAMPLE_POLICY_PATH,
                                 "--format", "json")
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["format_version"], 1)
        self.assertEqual(data["integrity"]["state"], "intact")
        self.assertEqual(data["unreadable_lines"], 0)
        (record,) = data["records"]
        self.assertEqual((record["ref"], record["action"], record["rule"], record["matched_arg"], record["tool"],
                          record["server"]), (decision.ref, "block", "deny_args[0]", "path", "read_file", "files"))
        self.assertTrue(any(line.startswith("to allow:") for line in record["text"]))
        self.assertTrue(any(line.startswith("policy now:") for line in record["text"]))

    def test_nothing_found_exits_1_with_an_empty_list_and_the_reason(self):
        self.firewall.check_call("read_file", {"path": "fine.txt"})
        code, out, _ = run_cli("explain", self.audit, "--format", "json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["records"], [])
        self.assertIn("no blocked calls", " ".join(data["notes"]))
        code, out, _ = run_cli("explain", self.audit, "--ref", "00000000", "--format", "json")
        self.assertEqual(code, 1)
        self.assertIn("No record in the log has ref 00000000", " ".join(json.loads(out)["notes"]))

    def test_hostile_text_in_the_log_is_made_printable(self):
        self.firewall.check_call("delete\x1b[2J_file", {"path": "\x07bell"})
        _, out, _ = run_cli("explain", self.audit, "--format", "json")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertEqual(len(json.loads(out)["records"]), 1)


class FindingNothing(TempFolderTest):
    def test_an_unknown_ref_exits_1(self):
        code, out, _ = run_cli("explain", self.write_log("a.jsonl", []), "--ref", "12345678")
        self.assertEqual(code, 1)
        self.assertIn("No record in the log has ref 12345678", out)

    def test_a_log_without_blocks_exits_1(self):
        log = self.write_log("a.jsonl", [{"event": "call", "tool": "x", "action": "allow"}])
        self.assertEqual(run_cli("explain", log)[0], 1)

    def test_something_that_is_not_a_ref_is_an_error(self):
        for text in ("zz", "123456789", "ref", "", "(ref 7f3a9c2)", "7f3a9c21; rm -rf"):
            with self.subTest(text=text):
                with self.assertRaises(CommandError):
                    parse_ref(text)
        self.assertEqual(parse_ref(" (ref 7F3A9C21) "), "7f3a9c21")

    def test_ref_and_last_cannot_be_given_together(self):
        log = self.write_log("a.jsonl", [])
        self.assertEqual(run_cli("explain", log, "--ref", "12345678", "--last", "2")[0], 2)

    def test_a_missing_log_is_an_error(self):
        code, _, err = run_cli("explain", self.folder / "none.jsonl")
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)


class HostileLogs(TempFolderTest):
    def test_odd_records_are_explained_without_crashing_or_escapes(self):
        records = [
            {"time": "t", "event": "call", "tool": "evil\x1b[2J", "action": "block", "rule": "default\x1b[31m",
             "matched_arg": "\x07", "reason": "r‮", "args": "[123 characters of arguments not logged]"},
            {"event": "call", "tool": ["not", "text"], "action": "block", "rule": {"a": 1}, "args": [1, 2]},
            {"event": "call", "tool": "t", "action": "block", "rule": "tools." + "x" * 5000, "args": {"a": 1}},
            {"event": "call", "tool": "t", "action": "block", "rule": "deny_args[" + "9" * 5000 + "]"},
            {"event": "result", "tool": "t", "action": "block", "rule": "injection",
             "findings": [None, {"rule": "\x1b", "severity": 5, "excerpt": ["x"]}, *([{}] * 20)]},
            {"event": "call", "tool": "t", "action": "block", "rule": "default", "args": "[not logged]"},
            "[" * 100_000,
            "not json",
        ]
        log = self.write_log("audit.jsonl", records)
        for options in ([], ["--policy", EXAMPLE]):
            with self.subTest(options=options):
                code, out, err = run_cli("explain", log, "--last", "10", *options)
                self.assertEqual(code, 0, err)
                self.assertNotIn("\x1b", out)
                self.assertNotIn("\x07", out)
                self.assertNotIn("‮", out)
                self.assertIn("2 line(s) of the log could not be read", out)
                self.assertIn("findings:    [5     ] \\x1b", out)
                self.assertEqual("cannot check the call again" in out, bool(options))

    def test_a_ref_shared_by_very_many_records_shows_a_bounded_number(self):
        record = {"event": "call", "tool": "t", "action": "block", "rule": "default", "ref": "aaaaaaaa"}
        log = self.write_log("audit.jsonl", [record] * (MAX_REF_MATCHES + 5))
        _, out, _ = run_cli("explain", log, "--ref", "aaaaaaaa")
        self.assertIn(f"{MAX_REF_MATCHES + 5} records have ref aaaaaaaa; the first {MAX_REF_MATCHES} are shown", out)
        self.assertEqual(out.count("ref aaaaaaaa  "), MAX_REF_MATCHES)

    def test_a_log_from_before_rule_ids_is_explained_from_its_reason(self):
        old = {"time": "t", "event": "call", "tool": "read_file", "action": "block",
               "reason": "an argument has a value the policy denies"}
        _, out, _ = run_cli("explain", self.write_log("audit.jsonl", [json.dumps(old)]))
        self.assertIn("(not named: a log written before 0.5)", out)
        self.assertIn("names no rule", out)


RAW = {
    "default": "block",
    "deny_args": [{"arg": "*", "pattern": templates.CREDENTIAL_PATTERN}],
    "tools": {
        "read_file": "allow",
        "fetch_page": "allow",
        "send_email": {
            "action": "allow",
            "allow_args": [{"arg": "to", "type": "email", "domains": ["example.com"]}],
            "other_args": "block",
        },
        "Bash": {"action": "allow", "command": {"deny_classes": ["network", "secret_read"]}},
    },
}


class FromAReferenceToTheRuleAndADraftedException(TempFolderTest):
    """From "(ref xxxxxxxx)" to the rule, what it matched, its line in the policy file, and a drafted exception."""

    def setUp(self):
        super().setUp()
        self.policy = self.write("policy.json", json.dumps(RAW, indent=2) + "\n")
        self.audit = self.folder / "audit.jsonl"
        self.firewall = Firewall(Policy.from_file(self.policy), audit_path=self.audit, server_name="mail")

    def explain(self, ref, *options):
        code, out, err = run_cli("explain", self.audit, "--ref", ref, "--policy", self.policy, *options)
        self.assertEqual(code, 0, err)
        return out

    def line_of(self, text):
        lines = self.policy.read_text(encoding="utf-8").splitlines()
        return 1 + next(number for number, line in enumerate(lines) if text in line)

    def drafted_json(self, out):
        """The JSON of the first change a draft printed, as the operator would copy it."""
        lines = out.split("draft:")[1].splitlines()
        start = next(number for number, line in enumerate(lines) if line.rstrip().endswith(":") and "1. " in line)
        copied = []
        for line in lines[start + 1:]:
            if "What else it lets through" in line:
                break
            copied.append(line)
        return "\n".join(copied)

    def test_the_rule_what_it_matched_and_its_line_in_the_file_are_shown(self):
        decision = self.firewall.check_call("send_email", {"to": "eve@other.org"})
        out = self.explain(decision.ref)
        self.assertIn("decided by:  tools.send_email.allow_args[0], argument 'to'", out)
        self.assertIn('matched:     the value of argument \'to\': "eve@other.org"', out)
        # The entry opens on the line before its "arg".
        self.assertIn('in the file: "tools" > "send_email" > "allow_args" > [0], line '
                      f"{self.line_of('{QUOTE}arg{QUOTE}: {QUOTE}to{QUOTE}'.format(QUOTE=chr(34))) - 1} of", out)
        self.assertNotIn("draft", out)  # only when asked for

    def test_a_block_by_the_default_and_by_a_tool_rule_say_what_matched(self):
        default = self.firewall.check_call("list_issues", {"repo": "acme/site"})
        out = self.explain(default.ref)
        self.assertIn("matched:     nothing: no tool rule is for 'list_issues', so the default decided", out)
        self.assertIn('in the file: "default", line 2 of', out)

    def test_a_block_by_a_tool_rule_names_the_rule_that_is_the_one_for_the_tool(self):
        policy = self.write("wild.json", json.dumps({"tools": {"delete_*": "block"}}, indent=2))
        audit = self.folder / "wild.jsonl"
        decision = Firewall(Policy.from_file(policy), audit_path=audit).check_call("delete_draft", {"id": "7"})
        _, out, _ = run_cli("explain", audit, "--ref", decision.ref, "--policy", policy)
        self.assertIn("matched:     the tool's name: the rule 'delete_*' is the one for 'delete_draft'", out)
        self.assertIn('in the file: "tools" > "delete_*", line 3 of', out)

    def test_a_built_in_check_is_said_to_be_in_no_file(self):
        with self.assertRaises(BlockedError) as caught:
            self.firewall.run("fetch_page", {"url": "https://x.example"}, lambda url: INJECTION)
        out = self.explain(caught.exception.decision.ref, "--draft")
        self.assertIn('"injection" > "block_severity" is not written in', out)
        self.assertIn("no draft:    The content was withheld for prompt injection.", out)
        refused = self.firewall.refuse("t", "why")
        self.assertIn("in the file: nowhere: this check is built in", self.explain(refused.ref))

    def test_a_draft_is_printed_as_json_to_paste_and_nothing_is_written(self):
        decision = self.firewall.check_call("send_email", {"to": "eve@other.org"})
        before = self.policy.read_bytes()
        files = sorted(path.name for path in self.folder.iterdir())
        out = self.explain(decision.ref, "--draft")
        self.assertEqual(self.policy.read_bytes(), before)
        self.assertEqual(sorted(path.name for path in self.folder.iterdir()), files)
        self.assertIn("draft:       The narrowest change to the policy after which it no longer refuses this call. ",
                      out)
        self.assertIn("what else it lets through. Nothing was written: explain never changes a policy file.", out)
        self.assertIn("Nothing was written:", out)
        self.assertIn('1. Replace "tools" > "send_email" > "allow_args" > [0] > "domains" (line ', out)
        self.assertEqual(json.loads(self.drafted_json(out)), ["example.com", "other.org"])
        self.assertIn("What else it lets through: More than this call: every address at other.org", out)
        self.assertIn("run agent-sentinel validate on the file.", out)

    def test_the_draft_for_a_tool_without_a_rule_pastes_into_the_policy_and_lets_only_that_call_through(self):
        args = {"repo": "acme/site", "state": "open"}
        decision = self.firewall.check_call("list_issues", args)
        out = self.explain(decision.ref, "--draft")
        self.assertIn('1. In "tools" (line 9), add the key:', out)
        pasted = json.loads("{" + self.drafted_json(out) + "}")
        changed = copy.deepcopy(RAW)
        changed["tools"].update(pasted)
        policy = Policy.from_dict(changed)
        self.assertEqual(policy.evaluate("list_issues", args).action, "allow")
        self.assertEqual(policy.evaluate("list_issues", {**args, "repo": "acme/other"}).action, "block")
        self.assertIn("What else it lets through: Nothing else", out)

    def test_a_command_with_two_programs_gets_two_numbered_changes(self):
        decision = self.firewall.check_call("Bash", {"command": "git fetch origin && git push origin main"})
        out = self.explain(decision.ref, "--draft")
        self.assertIn('1. In "tools" > "Bash" > "command" (line ', out)
        self.assertIn('"allow_programs": [', out)
        self.assertIn('2. In the list "tools" > "Bash" > "command" > "allow_programs" (which change 1 writes), add',
                      out)
        self.assertIn('"git push origin main"', out)

    def test_no_exception_is_drafted_for_a_credential_file_or_a_protective_rule(self):
        credential = self.firewall.check_call("read_file", {"path": "/home/me/.ssh/id_rsa"})
        command = self.firewall.check_call("Bash", {"command": "cat ~/.aws/credentials"})
        secret = self.firewall.check_call("read_file", {"path": "ghp_" + "a1B2c3D4e5" * 4})
        for decision, said in ((credential, "names a file agent-sentinel protects"),
                               (command, "names a file agent-sentinel protects"),
                               (secret, "The secret guard keeps keys and tokens out")):
            with self.subTest(said=said):
                out = self.explain(decision.ref, "--draft")
                self.assertIn("no draft:", out)
                self.assertIn(said, out)
                self.assertNotIn("What else it lets through", out)
                self.assertNotIn("Nothing was written", out)

    def test_draft_needs_the_policy(self):
        decision = self.firewall.check_call("list_issues", {})
        code, out, err = run_cli("explain", self.audit, "--ref", decision.ref, "--draft")
        self.assertEqual(code, 2)
        self.assertIn("--draft needs --policy", err)
        self.assertNotIn("draft:", out)

    def test_every_block_of_last_gets_its_own_draft_or_reason(self):
        self.firewall.check_call("list_issues", {})
        self.firewall.check_call("read_file", {"path": ".env"})
        _, out, _ = run_cli("explain", self.audit, "--last", "2", "--policy", self.policy, "--draft")
        self.assertEqual(out.count("\n  draft:"), 1)
        self.assertEqual(out.count("\n  no draft:"), 1)


class DraftsFromLogsThisMachineDidNotWrite(TempFolderTest):
    def setUp(self):
        super().setUp()
        self.policy = self.write("policy.json", json.dumps(RAW, indent=2) + "\n")

    def chained_log(self, name, records):
        """Write a log whose hash chain is intact and holds these records after the firewall's own first two.

        The chain has no key, so any program that can write the file can
        make one: that is what a copied log, or a careful forgery, looks like.
        """
        path = self.folder / name
        Firewall(Policy.from_dict({"default": "allow"}), audit_path=path).check_call("noop", {})
        last = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])
        seq, prev = last["seq"], last["hash"]
        with open(path, "ab") as handle:
            for record in records:
                seq += 1
                line, prev = chained_line(json.dumps(record), seq, prev, None)
                handle.write(line)
        return path

    def draft(self, records, *options, chained=True):
        log = self.chained_log("audit.jsonl", records) if chained else self.write_log("audit.jsonl", records)
        return run_cli("explain", log, "--policy", self.policy, "--draft", *options)

    def test_a_chained_log_of_another_machine_is_drafted_from(self):
        # No matched_arg, no call_id, no server: a log copied from elsewhere, with its chain.
        old = {"time": "2026-01-05T10:00:00Z", "event": "call", "tool": "list_issues", "action": "block",
               "rule": "default", "ref": "0123abcd", "args": {"repo": "acme/site"}}
        code, out, _ = self.draft([old], "--ref", "0123abcd")
        self.assertEqual(code, 0)
        self.assertIn("Integrity: hash chain intact", out)
        self.assertIn('"list_issues": {', out)
        before_rules = {"time": "t", "event": "call", "tool": "list_issues", "action": "block", "reason": "denied"}
        _, out, _ = self.draft([before_rules])
        self.assertIn("no draft:    The record names no rule", out)

    def test_a_log_without_a_chain_is_explained_and_gets_no_draft(self):
        # What 0.5 wrote, or a log someone copied, trimmed or wrote: nothing vouches for a record of it.
        old = {"time": "2026-01-05T10:00:00Z", "event": "call", "tool": "list_issues", "action": "block",
               "rule": "default", "ref": "0123abcd", "args": {"repo": "acme/site"}}
        code, out, _ = self.draft([old], "--ref", "0123abcd", chained=False)
        self.assertEqual(code, 0)
        self.assertIn("Integrity: no hash chain", out)
        self.assertIn("to allow:    No tool rule matches 'list_issues'", out)
        self.assertIn("policy now:  BLOCK (default)", out)
        self.assertIn("no draft:    The line this record is on has no chain fields", out)
        self.assertNotIn("What else it lets through", out)

    def test_stripping_the_chain_fields_from_a_changed_log_gets_no_draft_either(self):
        # The broken chain gets no draft; taking the chain away altogether must not be the way to one.
        audit = self.folder / "real.jsonl"
        firewall = Firewall(Policy.from_file(self.policy), audit_path=audit)
        firewall.check_call("read_file", {"path": "a.txt"})
        decision = firewall.check_call("list_issues", {"repo": "acme/site"})
        stripped = []
        for line in audit.read_text(encoding="utf-8").splitlines():
            record = json.loads(line.replace("acme/site", "acme/prod"))
            stripped.append({key: value for key, value in record.items() if key not in ("seq", "prev", "hash")})
        log = self.write_log("stripped.jsonl", stripped)
        code, out, _ = run_cli("explain", log, "--ref", decision.ref, "--policy", self.policy, "--draft")
        self.assertEqual(code, 0)
        self.assertIn("Integrity: no hash chain", out)
        self.assertIn("to allow:", out)
        self.assertIn("no draft:    The line this record is on has no chain fields", out)
        self.assertNotIn("What else it lets through", out)

    def test_a_record_before_the_chain_begins_gets_no_draft_and_one_inside_it_does(self):
        # A log 0.5 began and a later version went on with: its first lines have no chain fields.
        old = {"time": "2026-01-05T10:00:00Z", "event": "call", "tool": "list_pulls", "action": "block",
               "rule": "default", "ref": "0123abcd", "args": {"repo": "acme/site"}}
        audit = self.write_log("mixed.jsonl", [old])
        decision = Firewall(Policy.from_file(self.policy), audit_path=audit).check_call("list_issues", {"repo": "a/b"})
        code, out, _ = run_cli("explain", audit, "--ref", "0123abcd", "--policy", self.policy, "--draft")
        self.assertEqual(code, 0)
        self.assertIn("PARTLY CHECKED", out)
        self.assertIn("no draft:    The line this record is on has no chain fields", out)
        _, out, _ = run_cli("explain", audit, "--ref", decision.ref, "--policy", self.policy, "--draft")
        self.assertIn('"list_issues": {', out)
        self.assertIn("What else it lets through: Nothing else", out)

    def test_a_record_with_more_arguments_than_the_firewall_logs_is_explained_fast_and_gets_no_draft(self):
        # 200,000 arguments on one line of 3 MB: checking them against the policy again took seconds.
        many = {f"k{number}": "v" for number in range(200_000)}
        long = {"text": "x" * (MAX_LOGGED_ARGS_CHARS + 1)}
        for args in (many, long):
            record = {"event": "call", "tool": "list_issues", "action": "block", "rule": "default",
                      "ref": "0123abcd", "args": args}
            log = self.chained_log("audit.jsonl", [record])
            with self.subTest(arguments=len(args)), mock.patch.object(Policy, "evaluate") as evaluate:
                started = time.monotonic()
                code, out, _ = run_cli("explain", log, "--ref", "0123abcd", "--policy", self.policy, "--draft")
                self.assertLess(time.monotonic() - started, support.time_limit(10))
                evaluate.assert_not_called()
                self.assertEqual(code, 0)
                self.assertIn("to allow:    No tool rule matches 'list_issues'", out)
                self.assertIn("policy now:  cannot check the call again: its arguments are longer than the firewall "
                              "writes", out)
                self.assertIn("no draft:    The record's arguments are longer than the firewall writes into a log",
                              out)
                self.assertNotIn("What else it lets through", out)
            log.unlink()

    def test_arguments_as_long_as_the_firewall_logs_are_still_checked_again(self):
        firewall = Firewall(Policy.from_file(self.policy), audit_path=self.folder / "real.jsonl")
        decision = firewall.check_call("list_issues", {"text": "x" * (MAX_LOGGED_ARGS_CHARS - 20)})
        _, out, _ = run_cli("explain", self.folder / "real.jsonl", "--ref", decision.ref, "--policy", self.policy,
                            "--draft")
        self.assertIn('arguments:   text="xxx', out)
        self.assertIn("policy now:  BLOCK (default), for the arguments as logged", out)
        self.assertIn("no draft:    The call's arguments are too long", out)

    def test_hostile_records_give_no_draft_and_no_escape_sequences(self):
        records = [
            {"event": "call", "tool": "evil\x1b[2J", "action": "block", "rule": "default",
             "args": {"\x1b[31m": "\x07"}},
            {"event": "call", "tool": ["not", "text"], "action": "block", "rule": {"a": 1}, "args": [1, 2]},
            {"event": "call", "tool": "t", "action": "block", "rule": "tools." + "x" * 5000, "args": {"a": 1}},
            {"event": "call", "tool": "t", "action": "block", "rule": "default", "args": "[not logged]"},
            {"event": "call", "tool": "note", "action": "block", "rule": "default",
             "args": {"text": "caf\u00e9 \u202e \x1b]0;title\x07 \"quoted\""}},
            {"event": "call", "tool": "t", "action": "block", "rule": "default", "args": {"a": "x" * 50_000}},
        ]
        code, out, err = self.draft(records, "--last", "10")
        self.assertEqual(code, 0, err)
        for hostile in ("\x1b", "\x07", "\u202e"):
            self.assertNotIn(hostile, out)
        self.assertEqual(out.count("\n  no draft:"), 5, out)
        self.assertEqual(out.count("\n  draft:"), 1, out)
        # The one draft holds the hostile value as JSON escapes: printable, and still the same value.
        self.assertIn('"caf\\u00e9 \\u202e \\u001b]0;title\\u0007 \\"quoted\\""', out)

    def test_a_damaged_log_is_explained_and_gets_no_draft(self):
        # A line that cannot be read may be a record someone removed or replaced: the blocks that can be
        # read are still explained, and nothing is drafted from any of them.
        good = {"event": "call", "tool": "list_issues", "action": "block", "rule": "default", "ref": "0123abcd",
                "args": {"repo": "acme/site"}}
        for damage in ("not json", "{" * 100_000, json.dumps(good)[:-9]):
            with self.subTest(damage=damage[:20]):
                code, out, _ = self.draft([good, damage], "--ref", "0123abcd", chained=False)
                self.assertEqual(code, 0)
                self.assertIn("1 line(s) of the log could not be read", out)
                self.assertIn("to allow:", out)
                self.assertIn("no draft:    The log's hash chain is broken", out)
                self.assertNotIn("What else it lets through", out)

    def test_a_record_found_in_a_rotated_file_is_explained_and_gets_no_draft(self):
        # explain --ref looks in FILE.1 when the log has no such reference, and checks no chain there.
        old = {"event": "call", "tool": "list_issues", "action": "block", "rule": "default", "ref": "0123abcd",
               "args": {"repo": "acme/site"}}
        self.chained_log("audit.jsonl.1", [old])
        newer = {"event": "call", "tool": "read_file", "action": "allow", "rule": "tools.read_file"}
        code, out, _ = self.draft([newer], "--ref", "0123abcd")
        self.assertEqual(code, 0)
        self.assertIn("a file this log was rotated to", out)
        self.assertIn("to allow:", out)
        self.assertIn("no draft:    The record is in a rotated file whose hash chain was not checked here", out)
        self.assertNotIn("What else it lets through", out)
        # Asked of that file itself, its chain is looked at, and the draft is made.
        code, out, _ = run_cli("explain", self.folder / "audit.jsonl.1", "--ref", "0123abcd", "--policy", self.policy,
                               "--draft")
        self.assertIn('"list_issues": {', out)

    def test_a_log_whose_chain_is_broken_gets_no_draft(self):
        audit = self.folder / "real.jsonl"
        firewall = Firewall(Policy.from_file(self.policy), audit_path=audit)
        firewall.check_call("read_file", {"path": "a.txt"})
        decision = firewall.check_call("list_issues", {"repo": "acme/site"})
        lines = audit.read_text(encoding="utf-8").splitlines()
        # Someone edited the blocked record, to have an exception drafted for another call.
        lines[-1] = lines[-1].replace("acme/site", "acme/prod")
        audit.write_text("\n".join(lines) + "\n", encoding="utf-8")
        code, out, _ = run_cli("explain", audit, "--ref", decision.ref, "--policy", self.policy, "--draft")
        self.assertEqual(code, 0)
        self.assertIn("BROKEN", out)
        self.assertIn("no draft:    The log's hash chain is broken", out)
        self.assertNotIn("acme/prod\"\n", out.split("no draft:")[1])
        self.assertNotIn("What else it lets through", out)


if __name__ == "__main__":
    unittest.main()
