"""A read-only claim that the tool's name contradicts (0.69).

readOnlyHint is what the server says. A tool named run_pipeline or delete_file that claims it only reads is
not taken at its word where the claim would loosen a decision: annotations_action treats it as "other", and
init --trust-annotations does not allow it. inspect and init's notes say why. The first word of the name found
in either word list decides, so a server's or a host's prefix is passed over.
"""

import json
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401  (puts the project folder on sys.path)
from agent_sentinel import Firewall, Policy, cli_init
from agent_sentinel.policy import RULE_ANNOTATIONS
from agent_sentinel.server_probe import ListedTool
from agent_sentinel.session import change_word, claims_read_only

READ_ONLY = {"readOnlyHint": True}


class TheWordsOfAName(unittest.TestCase):
    def test_names_that_say_they_change_something(self):
        for name, word in (("run_pipeline", "run"), ("rerun_workflow", "rerun"), ("deleteFile", "delete"),
                           ("circleci_run_rollback_pipeline", "run"), ("mcp__github__create_issue", "create"),
                           ("issue-create", "create"), ("SendEmail", "send"), ("git.push", "push"),
                           ("DROP_TABLE", "drop"), ("k8s_scale_deployment", "scale"), ("browser_click", "click"),
                           ("browser_type", "type"), ("browser_fill_form", "fill"), ("browser_evaluate", "evaluate"),
                           ("fork_repository", "fork"), ("git_checkout", "checkout"), ("memory_store", "store"),
                           ("search_and_replace", "replace"), ("get_or_create_branch", "create"),
                           ("find_and_replace", "replace")):
            with self.subTest(name=name):
                self.assertEqual(change_word(name), word)

    def test_names_that_say_they_read_or_say_nothing(self):
        for name in ("list_runs", "github_get_run", "get_run_status", "dry_run",
                     "read_file", "browser_snapshot", "workflow_status", "listDeployments", "", "deployment",
                     "download_workflow_run_artifact", "mcp__cloud-run__list_services", "mcp__RunPod__list_pods",
                     "mcp__deploy-bot__get_status", "search_and_list"):
            with self.subTest(name=name):
                self.assertIsNone(change_word(name))
        self.assertIsNone(change_word(None))

    def test_only_the_first_words_are_looked_at(self):
        self.assertIsNone(change_word("x_" * 40 + "delete"))
        self.assertEqual(change_word("x_" * 10 + "delete"), "delete")

    def test_the_claim(self):
        self.assertTrue(claims_read_only("list_runs", READ_ONLY))
        self.assertFalse(claims_read_only("run_pipeline", READ_ONLY))
        self.assertFalse(claims_read_only("list_runs", {"readOnlyHint": True, "destructiveHint": True}))
        self.assertFalse(claims_read_only("list_runs", None))


class AnnotationsAction(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = Path(tmp.name) / "audit.jsonl"

    def test_a_read_only_claim_the_name_contradicts_counts_as_other(self):
        firewall = Firewall(Policy.from_dict({"default": "allow", "annotations_action": {"other": "block"}}),
                            audit_path=self.audit)
        firewall.learn_annotations("list_runs", READ_ONLY)
        firewall.learn_annotations("run_pipeline", READ_ONLY)
        self.assertTrue(firewall.check_call("list_runs", {}).allowed)
        decision = firewall.check_call("run_pipeline", {})
        self.assertEqual((decision.allowed, decision.rule), (False, RULE_ANNOTATIONS))
        reasons = [json.loads(line)["reason"] for line in self.audit.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any("its name says it changes something ('run')" in reason for reason in reasons))

    def test_a_tool_that_never_claimed_read_only_is_told_as_before(self):
        firewall = Firewall(Policy.from_dict({"default": "allow", "annotations_action": {"other": "block"}}),
                            audit_path=self.audit)
        firewall.learn_annotations("delete_file", {"readOnlyHint": False})
        firewall.learn_annotations("remove_item", {})
        for tool in ("delete_file", "remove_item"):
            self.assertFalse(firewall.check_call(tool, {}).allowed)
        reasons = [json.loads(line)["reason"] for line in self.audit.read_text(encoding="utf-8").splitlines()]
        reasons = [reason for reason in reasons if reason.startswith("no rule names")]
        self.assertEqual(len(reasons), 2)
        self.assertTrue(all("not annotated read-only" in reason for reason in reasons), reasons)
        self.assertFalse(any("its name says" in reason for reason in reasons))

    def test_a_rule_that_names_the_tool_still_decides(self):
        firewall = Firewall(Policy.from_dict({"default": "block", "tools": {"run_pipeline": "allow"},
                                              "annotations_action": {"other": "block"}}), audit_path=self.audit)
        firewall.learn_annotations("run_pipeline", READ_ONLY)
        self.assertTrue(firewall.check_call("run_pipeline", {}).allowed)


class InitAndInspect(unittest.TestCase):
    def test_trust_annotations_does_not_allow_it_and_the_notes_say_why(self):
        tools = [ListedTool("list_runs", True, hints={"readOnlyHint": True}),
                 ListedTool("run_pipeline", True, hints={"readOnlyHint": True})]
        choices = cli_init.decide(tools, trust_annotations=True, asker=None)
        self.assertEqual([(choice.tool.name, choice.action) for choice in choices],
                         [("list_runs", "allow"), ("run_pipeline", "block")])
        self.assertNotIn("candidate to allow", choices[1].why)

    def test_the_claim_in_words(self):
        self.assertEqual(ListedTool("run_pipeline", True, hints={"readOnlyHint": True}).claim(),
                         "read-only (unverified; its name says it changes something: 'run')")
        self.assertEqual(ListedTool("list_runs", True, hints={"readOnlyHint": True}).claim(), "read-only (unverified)")
        self.assertEqual(ListedTool("delete", True, hints={"destructiveHint": True}).claim(),
                         "destructive (unverified)")
        self.assertIsNone(ListedTool("delete", True, hints={"destructiveHint": True}).doubted)
        self.assertEqual(ListedTool("plain", True).claim(), "")


if __name__ == "__main__":
    unittest.main()
