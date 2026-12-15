"""Policy slips that loaded and did nothing, and a policy switched without a trace (0.56).

- An exact tool rule no longer drops a matching wildcard's `requires`, nor a
  schema_checks setting it does not name itself.
- `validate` warns about a setting that switches a default-on guard off,
  about a server_requests or client_requests entry that names no MCP method,
  about a tool rule named like a Claude Code tool in another case, and about
  a deny_args entry whose arg looks like a path into a nested argument.
- `audit verify` notes a session whose records name another policy than its
  earlier ones with nothing between to say the policy changed.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from agent_sentinel import Firewall, Policy, audit_chain

FS_POLICY = {
    "default": "block",
    "tools": {
        "mcp__fs__*": {"action": "allow", "schema_checks": {"arguments": "enforce", "undeclared_args": "block"},
                       "requires": [{"tool": "mcp__fs__read_file", "same_args": ["path"]}]},
        "mcp__fs__write_file": {"action": "allow"},
        "mcp__fs__loose": {"action": "allow", "schema_checks": {"arguments": "off"}},
    },
}


class AnExactRuleKeepsTheWildcardsRestrictions(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.from_dict(FS_POLICY)

    def test_requires_of_a_wildcard_apply_next_to_an_exact_rule(self):
        for tool in ("mcp__fs__write_file", "mcp__fs__edit_file"):
            with self.subTest(tool=tool):
                (requirement,) = self.policy.requirements_for(tool)
                self.assertEqual(requirement.tool, "mcp__fs__read_file")

    def test_a_schema_check_an_exact_rule_does_not_name_stays_the_wildcards(self):
        checks = self.policy.schema_checks_for("mcp__fs__write_file")
        self.assertEqual((checks.arguments, checks.undeclared_args), ("enforce", "block"))

    def test_an_exact_rule_that_names_a_setting_still_makes_an_exception(self):
        checks = self.policy.schema_checks_for("mcp__fs__loose")
        self.assertEqual((checks.arguments, checks.undeclared_args), ("off", "block"))


class ValidateWarns(unittest.TestCase):
    def warnings(self, **data):
        return Policy.from_dict({"default": "block", **data}).warnings()

    def test_a_guard_switched_off_is_named(self):
        found = "\n".join(self.warnings(secrets={"in_arguments": "allow", "split_across_calls": "allow"},
                                         injection={"block_severity": None}, hook={"policy_changes": "audit"}))
        for setting in ("secrets.in_arguments", "secrets.split_across_calls", "injection.block_severity",
                        "hook.policy_changes"):
            self.assertIn(setting, found)

    def test_the_defaults_give_no_such_warning(self):
        self.assertEqual(self.warnings(), [])

    def test_a_method_name_in_the_wrong_case_is_named_with_the_right_one(self):
        found = self.warnings(server_requests={"sampling/createmessage": "block", "elicitation/create": "block"},
                              client_requests={"completion/Complete": "block", "*": "allow"})
        joined = "\n".join(found)
        self.assertIn("did you mean 'sampling/createMessage'", joined)
        self.assertIn("did you mean 'completion/complete'", joined)
        self.assertNotIn("server_requests.elicitation/create:", joined)

    def test_a_tool_named_in_the_wrong_case_is_named(self):
        found = "\n".join(Policy.from_dict({"default": "allow", "tools": {"webfetch": "block", "bash": "block",
                                                                           "Read": "allow"}})
                          .warnings())
        self.assertIn("tools.webfetch: tool names are case-sensitive, and Claude Code's tool is 'WebFetch'", found)
        self.assertNotIn("tools.bash:", found)  # Copilot CLI's own shell tool
        self.assertNotIn("tools.Read:", found)

    def test_a_deny_entry_that_looks_like_a_nested_path_is_named(self):
        found = "\n".join(self.warnings(tools={"http_request": {"action": "allow", "deny_args": [
            {"arg": "options.url", "contains": "evil.example"},
            {"arg": "headers/Authorization", "pattern": "."},
            {"arg": "url", "contains": "evil.example"},
        ]}}))
        self.assertIn("deny_args[0]: the arg 'options.url'", found)
        self.assertIn("deny_args[1]: the arg 'headers/Authorization'", found)
        self.assertNotIn("deny_args[2]", found)


class APolicySwitchedWithoutATrace(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.audit = self.folder / "audit.jsonl"

    def firewall(self, data, session="s1", name="policy.json"):
        path = self.folder / name
        path.write_text(__import__("json").dumps(data), encoding="utf-8")
        return Firewall(Policy.from_file(path), audit_path=self.audit, session_id=session)

    def report(self):
        return audit_chain.check_files([str(self.audit)])

    def test_a_session_whose_records_switch_policy_is_noted(self):
        self.firewall({"default": "block", "tools": {"Read": "allow"}}).check_call("Read", {"file_path": "a"})
        self.firewall({"default": "allow"}, name="policy2.json").check_call("Write", {"file_path": "b"})
        report = self.report()
        self.assertEqual(report.policy_switches, 1)
        self.assertEqual(report.switched_sessions, ["s1"])
        self.assertTrue(any("the hook did not see the change" in note for note in report.notes))

    def test_a_change_the_hook_recorded_and_another_session_are_not_noted(self):
        self.firewall({"default": "block", "tools": {"Read": "allow"}}).check_call("Read", {"file_path": "a"})
        changed = self.firewall({"default": "allow"}, name="policy2.json")
        changed.note("policy", "the policy file changed during the session", event="policy_change")
        changed.check_call("Write", {"file_path": "b"})
        self.firewall({"default": "block"}, session="s2", name="policy3.json").check_call("Read", {"file_path": "c"})
        report = self.report()
        self.assertEqual(report.policy_switches, 0)
        self.assertFalse(any("did not see the change" in note for note in report.notes))


if __name__ == "__main__":
    unittest.main()
