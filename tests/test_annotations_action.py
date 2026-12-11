"""annotations_action (0.38): what a tool's MCP annotations call for where no rule names the tool.

For a tool that only a wildcard rule or the default reaches, a tool annotated
readOnlyHint true (and not destructiveHint true) gets annotations_action.read_only,
any other tool annotations_action.other. It only makes a verdict stricter, never
looser, and it never overrides a rule that names the tool. It applies to tools
whose annotations the firewall read, and to every tool once the proxy said it
reads all tool lists (presume_unlisted_tools): the hooks are not affected.
"""

import json
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401  (puts the project folder on sys.path)
from agent_sentinel import Firewall, Policy, fix_hints
from agent_sentinel.policy import RULE_ANNOTATIONS, AnnotationsAction, PolicyError

READ_ONLY = {"readOnlyHint": True}
WRITES = {"readOnlyHint": False, "destructiveHint": True}


def policy(setting=None, default="allow", **more):
    data = {"default": default, **more}
    if setting is not None:
        data["annotations_action"] = setting
    return Policy.from_dict(data)


class Setting(unittest.TestCase):
    def test_reads_and_defaults(self):
        self.assertIsNone(policy().annotations_action)
        self.assertEqual(policy({}).annotations_action, AnnotationsAction("allow", "ask"))
        self.assertEqual(policy({"read_only": "ask", "other": "block"}).annotations_action,
                         AnnotationsAction("ask", "block"))

    def test_refuses_what_it_does_not_know(self):
        for bad in ([], {"other": "deny"}, {"read_only": True}, {"writes": "block"}):
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                policy(bad)

    def test_described(self):
        self.assertIn("annotations", policy().describe_rule(RULE_ANNOTATIONS))


class Decisions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = Path(tmp.name) / "audit.jsonl"

    def firewall(self, the_policy):
        return Firewall(the_policy, audit_path=self.audit)

    def test_read_only_tools_go_and_others_are_refused_under_the_default(self):
        firewall = self.firewall(policy({"other": "block"}))
        firewall.learn_annotations("search", READ_ONLY)
        firewall.learn_annotations("delete", WRITES)
        firewall.learn_annotations("plain", None)
        self.assertTrue(firewall.check_call("search", {"q": "x"}).allowed)
        for tool in ("delete", "plain"):
            decision = firewall.check_call(tool, {})
            self.assertEqual((decision.allowed, decision.rule), (False, RULE_ANNOTATIONS))
        reasons = [json.loads(line)["reason"] for line in self.audit.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any("not annotated read-only" in reason for reason in reasons))

    def test_read_only_but_destructive_is_not_read_only(self):
        firewall = self.firewall(policy({"other": "block"}))
        firewall.learn_annotations("odd", {"readOnlyHint": True, "destructiveHint": True})
        self.assertEqual(firewall.check_call("odd", {}).rule, RULE_ANNOTATIONS)

    def test_one_list_without_the_hint_makes_it_other_for_good(self):
        firewall = self.firewall(policy({"other": "block"}))
        firewall.learn_annotations("search", READ_ONLY)
        firewall.learn_annotations("search", {})
        firewall.learn_annotations("search", READ_ONLY)
        self.assertEqual(firewall.check_call("search", {}).rule, RULE_ANNOTATIONS)

    def test_a_rule_that_names_the_tool_decides(self):
        firewall = self.firewall(policy({"other": "block"}, tools={"delete": "allow", "del*": "allow"}))
        firewall.learn_annotations("delete", WRITES)
        firewall.learn_annotations("delta", WRITES)
        self.assertTrue(firewall.check_call("delete", {}).allowed)
        self.assertEqual(firewall.check_call("delta", {}).rule, RULE_ANNOTATIONS)  # only a wildcard reaches it

    def test_it_never_loosens(self):
        firewall = self.firewall(policy({"read_only": "allow"}, default="block"))
        firewall.learn_annotations("search", READ_ONLY)
        decision = firewall.check_call("search", {})
        self.assertFalse(decision.allowed)
        self.assertNotEqual(decision.rule, RULE_ANNOTATIONS)

    def test_a_read_only_setting_of_ask_can_be_stricter(self):
        firewall = self.firewall(policy({"read_only": "block", "other": "block"}))
        firewall.learn_annotations("search", READ_ONLY)
        self.assertEqual(firewall.check_call("search", {}).rule, RULE_ANNOTATIONS)

    def test_tools_whose_annotations_were_never_read_are_left_alone_until_the_proxy_says(self):
        firewall = self.firewall(policy({"other": "block"}))
        self.assertTrue(firewall.check_call("Bash", {"command": "ls"}).allowed)  # a hook: no tool list
        firewall.presume_unlisted_tools()
        decision = firewall.check_call("unknown", {})
        self.assertEqual(decision.rule, RULE_ANNOTATIONS)
        self.assertIn("has no annotations", json.loads(
            self.audit.read_text(encoding="utf-8").splitlines()[-1])["reason"])

    def test_off_when_not_set(self):
        firewall = self.firewall(policy())
        firewall.learn_annotations("delete", WRITES)
        firewall.presume_unlisted_tools()
        self.assertTrue(firewall.check_call("delete", {}).allowed)
        self.assertTrue(firewall.check_call("unknown", {}).allowed)


class Hints(unittest.TestCase):
    def test_hint_and_draft_name_the_tool(self):
        rule = fix_hints.classify(RULE_ANNOTATIONS)
        self.assertEqual(rule.kind, "annotations")
        self.assertIsNone(fix_hints.no_draft_reason(rule))
        self.assertIn("'delete'", fix_hints.fix_hint(RULE_ANNOTATIONS, tool="delete"))


if __name__ == "__main__":
    unittest.main()
