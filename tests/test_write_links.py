"""A write tool's path that is a link is judged where it leads (0.41).

A script in the project can make notes.txt a link to ~/.bashrc; Write to
notes.txt then writes ~/.bashrc. The hooks resolve a write tool's path
through its links, and when the policy judges the place it leads to more
strictly than the path as written, the call is judged by that place (an
audit note "symlink" says so). It never loosens: a link from a protected name
to an ordinary file is judged by its protected name.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (puts the project folder on sys.path)
from agent_sentinel import Firewall, Policy, claude_hooks, filelock

POLICY = {"default": "allow", "tools": {
    "Write": {"action": "allow", "deny_args": [{"arg": "file_path", "pattern": r"\.bashrc$", "action": "ask"}]},
}}


class Links(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = os.path.realpath(tmp.name)
        self.audit = Path(self.folder) / "audit.jsonl"
        self.firewall = Firewall(Policy.from_dict(POLICY), audit_path=self.audit)

    def event(self, path, tool="Write", argument="file_path"):
        return {"tool_name": tool, "tool_input": {argument: path, "content": "x"}, "cwd": self.folder,
                "tool_use_id": "t1"}

    def decided(self, event, links):
        def resolved(path):
            return links.get(os.path.normcase(path), os.path.normpath(path))

        with mock.patch.object(claude_hooks, "real_path", side_effect=resolved):
            return claude_hooks._call_decision(self.firewall, event)

    def records(self):
        return [json.loads(line) for line in self.audit.read_text(encoding="utf-8").splitlines()]

    def test_a_link_to_a_protected_file_is_judged_there(self):
        target = os.path.join(self.folder, "home", ".bashrc")
        links = {os.path.normcase(os.path.join(self.folder, "notes.txt")): target}
        decision = self.decided(self.event("notes.txt"), links)
        self.assertTrue(decision.pending)  # the rule asks about .bashrc
        notes = [record for record in self.records() if record.get("event") == claude_hooks.SYMLINK_EVENT]
        self.assertEqual(len(notes), 1)
        self.assertIn("leads to", notes[0]["reason"])
        self.assertIn(".bashrc", notes[0]["reason"])

    def test_a_plain_file_and_a_link_to_a_plain_file_go(self):
        self.assertTrue(self.decided(self.event("plain.txt"), {}).allowed)
        links = {os.path.normcase(os.path.join(self.folder, "a.txt")): os.path.join(self.folder, "b.txt")}
        self.assertTrue(self.decided(self.event("a.txt"), links).allowed)
        self.assertFalse(self.audit.exists() and any(
            record.get("event") == claude_hooks.SYMLINK_EVENT for record in self.records()))

    def test_it_never_loosens(self):
        links = {os.path.normcase(os.path.join(self.folder, ".bashrc")): os.path.join(self.folder, "plain.txt")}
        self.assertTrue(self.decided(self.event(".bashrc"), links).pending)

    def test_only_write_tools_and_their_path_arguments(self):
        target = os.path.join(self.folder, ".bashrc")
        links = {os.path.normcase(os.path.join(self.folder, "notes.txt")): target}
        self.assertIsNone(claude_hooks.resolved_write_input({"tool_name": "Read", "tool_input": {"file_path": "x"}}))
        for tool, argument in (("Edit", "file_path"), ("NotebookEdit", "notebook_path"), ("create", "path"),
                               ("write_file", "file_path")):
            with self.subTest(tool=tool), mock.patch.object(claude_hooks, "real_path",
                                                            side_effect=lambda p: links.get(os.path.normcase(p), p)):
                found = claude_hooks.resolved_write_input(self.event("notes.txt", tool, argument))
                self.assertEqual(found[0][argument], target)

    def test_a_path_through_a_share_is_not_resolved(self):
        with mock.patch.object(claude_hooks, "real_path", side_effect=ValueError("share")):
            self.assertIsNone(claude_hooks.resolved_write_input(self.event("notes.txt")))
        self.assertTrue(filelock.names_a_share("//attacker.example/share/x"))

    def test_a_real_link(self):
        target = os.path.join(self.folder, ".bashrc")
        Path(target).write_text("", encoding="utf-8")
        try:
            os.symlink(target, os.path.join(self.folder, "notes.txt"))
        except (OSError, NotImplementedError):
            self.skipTest("this system does not let the tests make a symbolic link")
        self.assertTrue(claude_hooks._call_decision(self.firewall, self.event("notes.txt")).pending)


if __name__ == "__main__":
    unittest.main()
