"""agent-sentinel's own commands that loosen or remove it are for a person, not for the agent it checks.

A hijacked agent that may run `agent-sentinel hook uninstall`, `agent-sentinel unwrap` or `pip uninstall
agent-sentinel-mcp` through its shell tool takes the guard away with one allowed call. The command reader
classes each of them as config_write, as it does `allow-once` and `resume`: the hook templates ask a person
about that class, and the strict one refuses it.
"""

import unittest

from agent_sentinel import Policy, templates
from agent_sentinel.commands import read_command

STARTER = Policy.from_dict(templates.template("claude-code"))
STRICT = Policy.from_dict(templates.template("claude-code-strict"))

LOOSENING = (
    ("agent-sentinel hook uninstall claude-code --apply", "bash"),
    ("agent-sentinel hook install claude-code --policy /tmp/loose.json --apply", "bash"),
    ("agent-sentinel --no-color hook uninstall codex", "bash"),
    ("/usr/local/bin/agent-sentinel unwrap --client claude-desktop --apply", "bash"),
    ("agent-sentinel wrap --client cursor --policy /tmp/loose.json --apply", "bash"),
    ("agent-sentinel pins forget --all", "bash"),
    ("agent-sentinel pins renew", "bash"),
    ("agent-sentinel pins accept docs", "bash"),
    ("env X=1 agent-sentinel unwrap --client cursor", "bash"),
    ("python -m agent_sentinel allow-once K7QM-2XPD", "bash"),
    ("python3 -m agent_sentinel hook uninstall claude-code", "bash"),
    ("python -I -m agent_sentinel.__main__ unwrap --client cursor", "bash"),
    ("py -3 -m agent_sentinel resume", "powershell"),
    ("agent-sentinel.exe hook uninstall claude-code", "powershell"),
    ("& agent-sentinel hook uninstall claude-code", "powershell"),
)

REMOVING = (
    ("pip uninstall -y agent-sentinel-mcp", "bash"),
    ("pip3 uninstall agent-sentinel", "bash"),
    ("python -m pip uninstall agent_sentinel", "bash"),
    ("pip uninstall -y Agent_Sentinel.MCP", "powershell"),
    ("sudo pip uninstall agent-sentinel-mcp", "bash"),
    ("pipx uninstall agent-sentinel-mcp", "bash"),
    ("uv pip uninstall agent-sentinel-mcp", "bash"),
    ("uv tool uninstall agent-sentinel-mcp", "bash"),
    ("conda remove agent-sentinel", "bash"),
    ("poetry remove agent-sentinel-mcp", "bash"),
)

ORDINARY = (
    ("agent-sentinel check --policy p.json Bash", "bash"),
    ("agent-sentinel stop --reason x", "bash"),
    ("agent-sentinel pins list", "bash"),
    ("agent-sentinel pins", "bash"),
    ("agent-sentinel scan-repo .", "bash"),
    ("agent-sentinel doctor", "bash"),
    ("agent-sentinel audit coverage", "bash"),
    ("agent-sentinel hook claude-code --policy p.json", "bash"),
    ("agent-sentinel hook selftest", "bash"),
    ("agent-sentinel init --template starter --out p.json", "bash"),
    ("python -m agent_sentinel validate p.json", "bash"),
    ("python -m agent_sentinel", "bash"),
    ("python -m unittest discover tests", "bash"),
    ("pip uninstall requests", "bash"),
    ("pip show agent-sentinel", "bash"),
    ("pip uninstall -r requirements.txt", "bash"),
    ("echo agent-sentinel unwrap", "bash"),
    ("git commit -m 'pip uninstall agent-sentinel'", "bash"),
    ("grep -r 'hook uninstall' docs", "bash"),
)


class OwnCommands(unittest.TestCase):
    def test_a_command_that_loosens_agent_sentinel_is_config_write(self):
        for text, shell in LOOSENING:
            with self.subTest(command=text):
                (finding,) = read_command(text, shell).findings
                self.assertEqual(finding.kind, "config_write")
                self.assertIn("only a person may run", finding.evidence)

    def test_a_command_that_removes_the_package_is_config_write(self):
        for text, shell in REMOVING:
            with self.subTest(command=text):
                self.assertIn("config_write", read_command(text, shell).kinds())

    def test_the_other_commands_stay_ordinary(self):
        for text, shell in ORDINARY:
            with self.subTest(command=text):
                reading = read_command(text, shell)
                self.assertIsNone(reading.unreadable)
                self.assertNotIn("config_write", reading.kinds())

    def test_the_templates_ask_and_the_strict_one_refuses(self):
        for text, shell in LOOSENING + REMOVING:
            tool = "PowerShell" if shell == "powershell" else "Bash"
            with self.subTest(command=text):
                asked = STARTER.evaluate(tool, {"command": text})
                self.assertEqual((asked.action, asked.rule), ("ask", f"tools.{tool}.command.config_write"))
                refused = STRICT.evaluate(tool, {"command": text})
                self.assertEqual((refused.action, refused.rule), ("block", f"tools.{tool}.command.config_write"))


if __name__ == "__main__":
    unittest.main()
