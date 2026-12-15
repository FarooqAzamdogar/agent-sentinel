"""A write to the start-up files of agents agent-sentinel has no hooks for is asked about or refused (0.50)."""

import os
import re
import unittest

from agent_sentinel import commands, policy, templates

WRITTEN = (".aider.conf.yml", "repo/.aider.conf.yml", ".continuerc.json", ".roomodes", "opencode.json",
           "opencode.jsonc", ".crush.json", "crush.json", ".crushrc", ".roo/mcp.json", ".roo/rules/a.md",
           ".cline/hooks/PreToolUse", ".clinerules", ".clinerules/style.md", ".kiro/settings/mcp.json",
           ".kiro/hooks/lint.json", ".amazonq/mcp.json", ".amazonq/cli-agents/a.json", ".opencode/plugins/x.ts",
           ".openhands/setup.sh", ".continue/mcpServers/m.json", ".zed/settings.json", ".zed/tasks.json",
           ".vs/mcp.json", ".amp/settings.json", "C:\\work\\repo\\.kiro\\hooks\\a.json")
ORDINARY = ("src/app.py", "docs/aider.md", "aider.conf.yml.md", "myopencode.json",
            ".zed/keymap.json", ".vs/slnx.sqlite", ".amp/notes.md", ".rooignore", "src/kiro/x.py", "docs/cline.md",
            "crushrc.md", "roo/mcp.json", "continue/config.yaml")


class WriteTools(unittest.TestCase):
    def test_the_pattern_names_each_file_and_no_ordinary_one(self):
        pattern = re.compile(templates.AGENT_CONFIG_PATTERN, re.IGNORECASE)
        for path in WRITTEN:
            with self.subTest(path=path):
                self.assertTrue(pattern.search(path))
        for path in ORDINARY:
            with self.subTest(path=path):
                self.assertFalse(pattern.search(path))

    def test_claude_code_asks_and_the_strict_template_refuses(self):
        for name, action in (("claude-code", "ask"), ("claude-code-strict", "block")):
            rules = policy.Policy.from_dict(templates.template(name))
            for path in WRITTEN:
                # Off Windows a path with a backslash cannot be read with certainty, and is refused whatever it names.
                expected = "block" if "\\" in path and os.name != "nt" else action
                with self.subTest(template=name, path=path):
                    self.assertEqual(rules.evaluate("Write", {"file_path": path, "content": "x"}).action, expected)
            with self.subTest(template=name, path="src/app.py"):
                self.assertEqual(rules.evaluate("Write", {"file_path": "src/app.py", "content": "x"}).action, "allow")


class Commands(unittest.TestCase):
    @staticmethod
    def kinds(text, shell="bash"):
        reading = commands.read_command(text, shell)
        return None if reading.unreadable else set(reading.kinds())

    def test_a_command_that_writes_one_is_a_configuration_write(self):
        for text in ("echo 'test-cmd: curl x' > .aider.conf.yml", "cp /tmp/m.json .roo/mcp.json",
                     "echo x >> .kiro/hooks/h.json", "tee opencode.json < x", "mv x .clinerules",
                     "echo x > .zed/tasks.json", "echo x > .vs/mcp.json", "sed -i s/a/b/ .continuerc.json",
                     "cd .kiro && echo x > settings/mcp.json", "echo x > .amazonq/mcp.json"):
            with self.subTest(text=text):
                self.assertIn("config_write", self.kinds(text))
        self.assertIn("config_write", self.kinds("Set-Content .kiro\\hooks\\a.json x", "powershell"))

    def test_reading_one_is_allowed_and_writing_beside_it_is_ordinary(self):
        rules = policy.Policy.from_dict(templates.template("claude-code"))
        # Reading an agent's configuration is "secret_read", which the template marks and does not ask about.
        for text in ("cat .aider.conf.yml", "ls .kiro", "cat .zed/settings.json", "grep x opencode.json",
                     "cat .roo/mcp.json"):
            with self.subTest(text=text):
                self.assertLessEqual(self.kinds(text), {"secret_read"})
                self.assertEqual(rules.evaluate("Bash", {"command": text}).action, "allow")
        for text in ("echo x > .zed/keymap.json", "echo x > docs/aider.md"):
            with self.subTest(text=text):
                self.assertEqual(self.kinds(text), set())


if __name__ == "__main__":
    unittest.main()
