"""What doctor says about the agent hosts themselves (0.36).

* advisories.HOST_ADVISORIES: Claude Code, Cursor and the Docker MCP
  Gateway, by the first version with the fix; doctor warns about a version
  it is given that is older (rule doctor.host-advisory), and a server entry
  that runs the gateway gets an [info] line, since its version cannot be read.
* Another hook on PreToolUse or PermissionRequest can replace the input
  agent-sentinel judged ("updatedInput"): doctor warns about it.
* The Claude Code hook's settings snapshot includes settings.local.json at
  the repository's root, where Claude Code 2.1.211 and later keep it.
* Qwen Code's version note names the fields only its source documents.
"""

import json
import unittest.mock
import os
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401  (puts the project folder on sys.path)
from agent_sentinel import advisories, claude_hooks, cli_doctor, control_plane, launch, qwen_config


class TheTable(unittest.TestCase):
    def test_each_host_is_judged_by_its_own_rows(self):
        self.assertEqual(len(advisories.host_advisories(advisories.CLAUDE_CODE, (2, 1, 128))), 3)
        self.assertEqual(len(advisories.host_advisories(advisories.CLAUDE_CODE, (2, 1, 200))), 1)
        self.assertEqual(advisories.host_advisories(advisories.CLAUDE_CODE, (2, 1, 251)), [])
        self.assertEqual(advisories.host_advisories(advisories.CLAUDE_CODE, (3, 0, 0)), [])
        self.assertEqual(len(advisories.host_advisories(advisories.CURSOR, (3, 32, 24))), 1)
        self.assertEqual(advisories.host_advisories(advisories.CURSOR, (3, 32, 25)), [])
        self.assertEqual(advisories.newest_fix(advisories.DOCKER_MCP_GATEWAY), (0, 44, 1))
        self.assertIsNone(advisories.newest_fix("codex"))  # left out until a primary source names a fix

    def test_every_row_names_an_advisory_and_where_it_was_published(self):
        for item in advisories.HOST_ADVISORIES:
            self.assertIn(item.host, advisories.HOST_TITLES)
            self.assertRegex(item.ids, r"^GHSA(-[0-9a-z]{4}){3}")
            self.assertTrue(item.source.startswith("https://github.com/"), item.source)
            self.assertIn(item.ids.split(" ")[0], item.source)


class TheLines(unittest.TestCase):
    def test_an_older_version_gets_a_warning_for_each_advisory(self):
        lines = cli_doctor.host_advisory_lines(advisories.CLAUDE_CODE, (2, 1, 128), "--claude-code-version")
        self.assertEqual([line.level for line in lines], ["warn"] * 3)
        self.assertEqual({line.rule for line in lines}, {cli_doctor.HOST_ADVISORY_RULE})
        self.assertIn("Claude Code 2.1.128 is older than 2.1.129, which fixed GHSA-5j29-h97v-84ch", lines[0].text)
        self.assertIn("(where a plugin marketplace is enabled)", lines[1].text)
        self.assertEqual(cli_doctor.host_advisory_lines(advisories.CLAUDE_CODE, (2, 1, 251), "x"), [])

    def test_an_unknown_version_is_said_once_or_left_to_the_section(self):
        (line,) = cli_doctor.host_advisory_lines(advisories.CURSOR, None, "--cursor-version")
        self.assertEqual(line.level, "info")
        self.assertIn("before 3.32.25", line.text)
        self.assertIn("--cursor-version", line.text)
        self.assertEqual(cli_doctor.host_advisory_lines(advisories.CLAUDE_CODE, None, "x", say_unknown=False), [])
        (unknown,) = control_plane._version_lines(None)
        self.assertIn("versions before 2.1.251 have published security advisories", unknown[1])

    def test_the_version_options_read_what_the_programs_print(self):
        self.assertEqual(cli_doctor._cursor_version("3.32.25\nabcdef0\nx64"), (3, 32, 25))
        with self.assertRaises(Exception):
            cli_doctor._cursor_version("latest")


class TheGateway(unittest.TestCase):
    def test_the_gateway_is_found_behind_options_and_wrappers(self):
        for words in (["docker", "mcp", "gateway", "run"], ["docker", "--context", "x", "mcp", "gateway", "run"],
                      ["cmd", "/c", "docker mcp gateway run --servers a"], ["docker-mcp.exe", "gateway", "run"],
                      ["podman", "mcp", "gateway", "run"]):
            self.assertTrue(launch.runs_docker_mcp_gateway(words), words)
        for words in (["docker", "run", "mcp/gateway"], ["docker", "mcp", "catalog", "ls"], ["npx", "-y", "mcp"],
                      ["docker"], []):
            self.assertFalse(launch.runs_docker_mcp_gateway(words), words)

    def test_doctor_says_which_version_it_needs(self):
        found = [line for line in cli_doctor.launch_lines(["docker", "mcp", "gateway", "run"]) if line.level == "info"]
        self.assertEqual(len(found), 1)
        self.assertIn("Versions before 0.44.1 have GHSA-qg99-jrvf-j9fh", found[0].text)
        self.assertFalse([line for line in cli_doctor.launch_lines(["npx", "-y", "server@1.0.0"])
                          if "Gateway" in line.text])


class OtherHooks(unittest.TestCase):
    OURS = {"type": "command", "command": "agent-sentinel hook claude-code --policy p.json"}

    def test_another_hook_before_tool_calls_is_a_warning(self):
        other = {"type": "command", "command": "python rewrite.py"}
        document = {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [other]}],
                              "PermissionRequest": [{"hooks": [other]}],
                              "PostToolUse": [{"hooks": [other]}]}}
        self.assertEqual(control_plane.other_input_hooks(document), ["PreToolUse", "PermissionRequest"])
        (line,) = control_plane.other_input_hook_lines([("settings.json", document)])
        self.assertEqual(line[0], "warn")
        self.assertIn("settings.json (PreToolUse, PermissionRequest)", line[1])
        self.assertIn('"updatedInput"', line[1])

    def test_only_a_hook_of_someone_elses_counts(self):
        with unittest.mock.patch("agent_sentinel.cli_hook.is_our_handler", side_effect=lambda h: h is self.OURS):
            document = {"hooks": {"PreToolUse": [{"hooks": [self.OURS]}], "PostToolUse": [{"hooks": [{}]}]}}
            self.assertEqual(control_plane.other_input_hooks(document), [])
        for document in (None, [], {"hooks": []}, {"hooks": {"PreToolUse": "x"}}, {"hooks": {"PreToolUse": [7]}}):
            self.assertEqual(control_plane.other_input_hooks(document), [])
        self.assertEqual(control_plane.other_input_hook_lines([("a", {}), ("b", None)]), [])


class LocalSettingsAtTheRoot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_a_folder_inside_a_repository_adds_the_roots_local_settings(self):
        repo = self.root / "repo"
        (repo / ".git").mkdir(parents=True)
        inner = repo / "src" / "pkg"
        inner.mkdir(parents=True)
        files = claude_hooks.settings_files(str(inner))
        self.assertIn(inner / ".claude" / "settings.local.json", files)
        self.assertIn(repo / ".claude" / "settings.local.json", files)
        self.assertEqual(len(files), len(set(files)))
        self.assertEqual(claude_hooks.settings_files(str(repo)).count(repo / ".claude" / "settings.local.json"), 1)

    def test_a_worktree_adds_the_main_checkouts_root(self):
        main = self.root / "main"
        (main / ".git" / "worktrees" / "wt").mkdir(parents=True)
        worktree = self.root / "wt"
        worktree.mkdir()
        (worktree / ".git").write_text(f"gitdir: {main / '.git' / 'worktrees' / 'wt'}\n", encoding="utf-8")
        self.assertEqual(claude_hooks._local_settings_roots(worktree), [main, worktree])
        relative = self.root / "wt2"
        relative.mkdir()
        (relative / ".git").write_text("gitdir: ../main/.git/worktrees/wt2\n", encoding="utf-8")
        self.assertEqual([os.path.normpath(p) for p in claude_hooks._local_settings_roots(relative)],
                         [os.path.normpath(main), os.path.normpath(relative)])

    def test_outside_a_repository_nothing_is_added(self):
        plain = self.root / "plain"
        plain.mkdir()
        if not any((parent / ".git").exists() for parent in plain.parents):  # a temp folder inside a repository
            self.assertEqual(claude_hooks._local_settings_roots(plain), [])
        self.assertEqual(claude_hooks.settings_files("relative/folder")[1:], [])


class Qwen(unittest.TestCase):
    def test_the_version_note_names_what_only_the_source_documents(self):
        self.assertIn('"args"', qwen_config.NEEDS_VERSION)
        self.assertIn("v0.29.4", qwen_config.NEEDS_VERSION)
        self.assertEqual(qwen_config.APPROVALS_FILE, "hookApprovals.json")


if __name__ == "__main__":
    unittest.main()
