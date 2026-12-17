"""`agent-sentinel hook install claude-code` (agent_sentinel/cli_hook.py).

Every test runs with HOME, USERPROFILE and the current folder inside a
temporary folder (IsolatedHomeTest): the real ~/.claude/settings.json of the
person running the tests is never read or changed.
"""

import contextlib
import json
import os
import sys
import unittest
from unittest import mock

from cli_support import IsolatedHomeTest, run_cli
from agent_sentinel import __version__, cli_hook, digests
from agent_sentinel.wrapping import PythonCheck

POLICY = {"default": "block", "tools": {"Read": "allow", "Bash": "ask", "mcp__github__*": "allow"}}
EXISTING = {
    "model": "opus",
    "hooks": {
        "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/local/bin/my-check"}]}],
        "Stop": [{"hooks": [{"type": "command", "command": "notify-send done"}]}],
    },
    "permissions": {"allow": ["Read"]},
}


class InstallTest(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        # The hooks' Python is checked by starting it; here it is said to be fine.
        check = mock.patch("agent_sentinel.cli_hook.this_python", return_value=PythonCheck(True, __version__))
        self.python_check = check.start()
        self.addCleanup(check.stop)
        self.policy = self.write("policy.json", POLICY)
        self.settings = self.user / ".claude" / "settings.json"

    def install(self, *args):
        return run_cli("hook", "install", "claude-code", "--policy", self.policy, *args)

    def place(self, document=EXISTING, text=None):
        self.settings.parent.mkdir(parents=True, exist_ok=True)
        self.settings.write_bytes((text if text is not None else json.dumps(document, indent=2)).encode("utf-8"))
        return self.settings.read_bytes()

    def backups(self):
        return sorted(path for path in self.settings.parent.iterdir() if path.name.endswith(".bak"))

    def our_handlers(self, document):
        return [handler for groups in document["hooks"].values() for group in groups for handler in group["hooks"]
                if cli_hook.is_our_handler(handler)]


class PrintingTheSnippet(InstallTest):
    def test_without_settings_it_prints_the_hooks_and_writes_nothing(self):
        code, out, err = self.install()
        self.assertEqual(code, 0, err)
        snippet = json.loads(out[out.index("{"):out.index("\nWhich file:")])
        hooks = snippet["hooks"]
        self.assertEqual(set(hooks), {"SessionStart", "PreToolUse", "PostToolUse", "PostToolUseFailure",
                                      "Elicitation", "ElicitationResult", "ConfigChange", "PreSkillShellCommand"})
        self.assertEqual(hooks["PreToolUse"][0]["matcher"], "*")
        self.assertEqual(hooks["PostToolUse"][0]["matcher"],
                         "WebFetch|WebSearch|ReadMcpResourceTool|ListMcpResourcesTool|mcp__.*")
        self.assertEqual(hooks["Elicitation"][0]["matcher"], "*")
        self.assertEqual(hooks["ElicitationResult"][0]["matcher"], "*")
        self.assertEqual(hooks["ConfigChange"][0]["matcher"],
                         "user_settings|project_settings|local_settings|policy_settings|skills")
        handler = hooks["PreToolUse"][0]["hooks"][0]
        self.assertEqual(handler["type"], "command")
        self.assertEqual(handler["command"], os.path.abspath(sys.executable))
        self.assertEqual(handler["args"][:5], ["-I", "-m", "agent_sentinel", "hook", "claude-code"])
        self.assertEqual(handler["onFailure"], "block")
        self.assertEqual(handler["timeout"], 60)
        options = dict(zip(handler["args"][5::2], handler["args"][6::2]))
        self.assertEqual(options, {
            "--policy": str(self.policy),
            "--audit": str(self.home / "audit.jsonl"),
            "--state-dir": str(self.home / "hook-state"),
        })
        self.assertIn("v2.1.295", out)
        self.assertFalse(self.settings.exists())
        self.assertFalse(self.home.exists())

    def test_the_options_reach_the_hooks(self):
        audit, state = self.folder / "logs" / "a.jsonl", self.folder / "st"
        code, out, _ = self.install("--audit", audit, "--state-dir", state, "--no-log-args", "--scan-all-results")
        self.assertEqual(code, 0)
        hooks = json.loads(out[out.index("{"):out.index("\nWhich file:")])["hooks"]
        handler = hooks["PostToolUse"][0]["hooks"][0]
        self.assertEqual(hooks["PostToolUse"][0]["matcher"], "*")
        self.assertEqual(handler["args"][-1], "--no-log-args")
        self.assertIn(str(audit), handler["args"])
        self.assertIn(str(state), handler["args"])

    def test_subagent_reports_are_scanned_only_on_request(self):
        code, out, _ = self.install("--scan-subagent-reports")
        self.assertEqual(code, 0)
        hooks = json.loads(out[out.index("{"):out.index("\nWhich file:")])["hooks"]
        matcher = "WebFetch|WebSearch|ReadMcpResourceTool|ListMcpResourcesTool|mcp__.*|Agent|SubagentHandback"
        self.assertEqual(hooks["PostToolUse"][0]["matcher"], matcher)
        self.assertEqual(hooks["PostToolUseFailure"][0]["matcher"], matcher)
        self.assertIn("MCP resources and subagent reports)", out)
        code, _, err = self.install("--scan-subagent-reports", "--scan-all-results")
        self.assertEqual(code, 2)
        self.assertIn("not allowed with argument", err)

    def test_it_warns_about_tools_whose_output_or_prompt_it_cannot_cover(self):
        self.policy = self.write("policy.json", {"default": "ask", "tools": {"Read": "allow"}})
        _, out, _ = self.install()
        self.assertIn("so is an 'ask' for SubagentHandback in auto mode", out)
        self.assertIn("Monitor, whose streamed events no hook can scan", out)
        self.assertNotIn("hook.config_changes", out)
        self.policy = self.write("policy.json", {"default": "block", "tools": {"Monitor": "block"},
                                                 "hook": {"config_changes": "block",
                                                          "treat_auto_as_non_prompting": True}})
        _, out, _ = self.install()
        self.assertIn("SubagentHandback, ReadMcpResourceTool, ListMcpResourcesTool, Monitor, MultiEdit,", out)
        self.assertIn("ToolSearch, Skill, TaskCreate, TaskUpdate, TaskList, TaskGet, TaskOutput, TaskStop, "
                      "BashOutput, KillShell (it has no rule", out)
        self.assertNotIn("whose streamed events", out)
        self.assertIn("is refused (hook.config_changes)", out)

    def test_it_says_what_the_session_features_of_the_policy_do_in_hook_mode(self):
        # The 0.6 session features: the warn notice, server_labels (proxy only), approval memory (never learns here).
        self.policy = self.write("policy.json", {"default": "ask", "tools": {"Read": "allow"}})
        _, out, _ = self.install()
        self.assertIn("approval memory (approvals) does not apply", out)
        self.assertNotIn("injection.warn_severity", out)
        self.assertNotIn("server_labels", out)
        self.assertIn("session limits, the end of the last output for the tail scan, the settings snapshot, and the "
                      "hash of the policy each session began with", out)
        # The --state-dir help lists the same contents; the two drifted apart once.
        _, help_text, _ = run_cli("hook", "claude-code", "--help")
        help_text = " ".join(help_text.split())
        for part in ("flow marks", "rate-limit counts", "session limits", "tail scan", "settings snapshot",
                     "hash of the policy"):
            with self.subTest(part=part):
                self.assertIn(part, help_text)
                self.assertIn(part, " ".join(out.split()))
        self.policy = self.write("policy.json", {"default": "block", "tools": {"Read": "allow"},
                                                 "injection": {"warn_severity": "medium"},
                                                 "server_labels": {"web": ["untrusted"]},
                                                 "flows": [{"after": ["untrusted"], "then": "sink",
                                                            "action": "block"}]})
        _, out, _ = self.install()
        self.assertIn("at or above medium (injection.warn_severity) reaches Claude with a notice", out)
        self.assertIn("server_labels apply in the proxy only", out)
        self.assertNotIn("approval memory", out)

    def test_a_python_that_finds_the_package_only_in_user_site_packages_runs_it_without_isolation(self):
        self.python_check.return_value = PythonCheck(False, __version__)
        code, out, _ = self.install()
        self.assertEqual(code, 0)
        self.assertIn('"-m",\n', out)
        self.assertNotIn('"-I"', out)
        self.assertIn("Warning:", out)

    def test_the_install_advice_names_an_install_that_works(self):
        self.python_check.return_value = PythonCheck(True, None)
        self.settings.parent.mkdir(parents=True)
        for args in ((), ("--settings", self.settings)):
            with self.subTest(args=args):
                code, out, _ = self.install(*args)
                self.assertEqual(code, 0)
                self.assertIn("python -m pip install git+https://github.com/FarooqAzamdogar/agent-sentinel.git", out)
                self.assertNotIn("pip install agent-sentinel", out)

    def test_a_leading_tilde_is_the_home_folder(self):
        # Windows PowerShell 5.1 and cmd pass "~" on as it is.
        self.write("user/hook-policy.json", POLICY)
        self.settings.parent.mkdir(parents=True)
        code, out, err = run_cli("hook", "install", "claude-code", "--policy", "~/hook-policy.json",
                                 "--audit", "~/logs/audit.jsonl", "--state-dir", "~/state",
                                 "--settings", "~/.claude/settings.json", "--apply")
        self.assertEqual(code, 0, err)
        (handler, *_) = self.our_handlers(json.loads(self.settings.read_text(encoding="utf-8")))
        options = dict(zip(handler["args"][5::2], handler["args"][6::2]))
        self.assertEqual(options, {"--policy": str(self.user / "hook-policy.json"),
                                   "--audit": str(self.user / "logs" / "audit.jsonl"),
                                   "--state-dir": str(self.user / "state")})
        self.assertFalse((self.project / "~").exists())

    def test_it_warns_when_the_policy_blocks_claude_codes_own_tools(self):
        _, out, _ = self.install()
        self.assertIn("the policy blocks Claude Code's own tools Glob, Grep, Edit, Write", out)
        self.assertIn("Its 'ask' rules show Claude Code's own permission prompt", out)

    def test_the_ask_note_counts_asks_from_command_checks(self):
        # Every rule allows, but the Bash command section asks: bypassPermissions still refuses those calls.
        self.policy.write_text(json.dumps({"tools": {"Bash": {"action": "allow",
                                                              "command": {"ask_classes": ["network"]}}}}),
                               encoding="utf-8")
        _, out, _ = self.install()
        self.assertIn("Its 'ask' rules show Claude Code's own permission prompt", out)
        self.policy.write_text(json.dumps({"tools": {"Bash": "allow"}}), encoding="utf-8")
        _, out, _ = self.install()
        self.assertNotIn("Its 'ask' rules", out)

    def test_a_policy_that_does_not_load_stops_it(self):
        self.policy.write_text('{"default": "deny"}', encoding="utf-8")
        code, out, err = self.install()
        self.assertEqual(code, 2)
        self.assertIn("Invalid policy", err)
        self.assertEqual(out, "")

    def test_apply_needs_a_settings_file(self):
        code, _, err = self.install("--apply")
        self.assertEqual(code, 2)
        self.assertIn("--apply needs --settings FILE", err)

    def test_a_path_with_a_placeholder_is_refused(self):
        code, _, err = self.install("--state-dir", self.folder / "${CLAUDE_PROJECT_DIR}")
        self.assertEqual(code, 2)
        self.assertIn("placeholder", err)


class ChangingASettingsFile(InstallTest):
    def test_by_default_it_shows_the_change_and_writes_nothing(self):
        before = self.place()
        code, out, err = self.install("--settings", self.settings)
        self.assertEqual(code, 0, err)
        self.assertIn("--- hooks (now)", out)
        self.assertIn("+++ hooks (with agent-sentinel)", out)
        self.assertIn("Nothing was changed. To make this change, run the same command with --apply.", out)
        self.assertEqual(self.settings.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_apply_adds_the_hooks_after_a_backup_and_keeps_everything_else(self):
        before = self.place()
        code, out, err = self.install("--settings", self.settings, "--apply")
        self.assertEqual(code, 0, err)
        (backup,) = self.backups()
        self.assertEqual(backup.read_bytes(), before)
        document = json.loads(self.settings.read_text(encoding="utf-8"))
        self.assertEqual((document["model"], document["permissions"]), ("opus", {"allow": ["Read"]}))
        self.assertEqual(list(document), ["model", "hooks", "permissions"])
        hooks = document["hooks"]
        self.assertEqual(hooks["Stop"], EXISTING["hooks"]["Stop"])
        self.assertEqual(hooks["PreToolUse"][0], EXISTING["hooks"]["PreToolUse"][0], "the user's own hook stays first")
        self.assertEqual(len(self.our_handlers(document)), 8)
        self.assertTrue((self.home / "hook-state").is_dir())
        self.assertIn("Backup of the original", out)

    def test_installing_twice_changes_nothing_and_another_policy_replaces_the_entries(self):
        self.place()
        self.install("--settings", self.settings, "--apply")
        after_first = self.settings.read_bytes()
        code, out, _ = self.install("--settings", self.settings, "--apply")
        self.assertEqual(code, 0)
        self.assertIn("already in it", out)
        self.assertEqual(self.settings.read_bytes(), after_first)
        other = self.write("other-policy.json", POLICY)
        run_cli("hook", "install", "claude-code", "--policy", other, "--settings", self.settings, "--apply")
        handlers = self.our_handlers(json.loads(self.settings.read_text(encoding="utf-8")))
        self.assertEqual(len(handlers), 8)
        self.assertTrue(all(str(other) in handler["args"] for handler in handlers))

    def test_a_missing_settings_file_is_created_only_with_apply(self):
        self.settings.parent.mkdir(parents=True)
        code, out, _ = self.install("--settings", self.settings)
        self.assertEqual(code, 0)
        self.assertIn("does not exist yet", out)
        self.assertFalse(self.settings.exists())
        code, out, _ = self.install("--settings", self.settings, "--apply")
        self.assertEqual(code, 0)
        self.assertEqual(set(json.loads(self.settings.read_text(encoding="utf-8"))), {"hooks"})
        self.assertIn("Created", out)

    def test_a_settings_file_in_a_missing_folder_is_refused(self):
        code, _, err = self.install("--settings", self.folder / "nowhere" / "settings.json", "--apply")
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

    def test_line_endings_and_a_compact_file_are_kept(self):
        self.place(text='{"model": "opus", "hooks": {}, "env": {"A": "1"}}\r\n')
        self.install("--settings", self.settings, "--apply")
        text = self.settings.read_bytes().decode("utf-8")
        self.assertTrue(text.startswith('{"model": "opus", "hooks": {"SessionStart": '))
        self.assertTrue(text.endswith(', "env": {"A": "1"}}\r\n'))

    def test_settings_that_cannot_be_read_safely_are_refused(self):
        for name, text, expected in (
            ("comments", '{\n  // mine\n  "hooks": {}\n}', "plain JSON"),
            ("hooks that are not an object", '{"hooks": []}', '"hooks" in the settings file is not an object'),
            ("an event that is not a list", '{"hooks": {"PreToolUse": {}}}', "is not a list"),
        ):
            with self.subTest(name):
                before = self.place(text=text)
                code, _, err = self.install("--settings", self.settings, "--apply")
                self.assertEqual(code, 2)
                self.assertIn(expected, err)
                self.assertEqual(self.settings.read_bytes(), before)

    def test_a_backslash_mistake_in_a_secret_is_located_without_quoting_it(self):
        before = self.place(text='{"env": {"ANTHROPIC_API_KEY": "abc\\Qsecretpart12345"}}')
        code, out, err = self.install("--settings", self.settings, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON: Invalid \\escape", err)
        self.assertNotIn("secretpart", out + err)
        self.assertEqual(self.settings.read_bytes(), before)

    def test_claude_codes_own_state_file_is_never_edited(self):
        state = self.write("user/.claude.json", {"projects": {}})
        code, _, err = self.install("--settings", state, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("never edits", err)

    def test_a_project_settings_file_warns_about_files_inside_the_project(self):
        settings = self.project / ".claude" / "settings.local.json"
        settings.parent.mkdir()
        code, out, _ = run_cli("hook", "install", "claude-code", "--policy", self.write("project/policy.json", POLICY),
                               "--settings", settings, "--state-dir", self.project / "state")
        self.assertEqual(code, 0)
        self.assertIn("Warning: the policy, the state folder would be inside the project folder", out)
        _, out, _ = self.install("--settings", self.settings)
        self.assertNotIn("inside the project folder", out)


class RecognisingOurEntries(InstallTest):
    def test_entries_that_run_the_hook_command_are_ours_and_others_are_not(self):
        ours = (
            {"type": "command", "command": "C:\\py\\python.exe", "args": ["-I", "-m", "agent_sentinel", "hook",
                                                                         "claude-code", "--policy", "p"]},
            {"type": "command", "command": "python -m agent_sentinel hook claude-code --policy p.json"},
            {"type": "command", "command": "C:\\py\\Scripts\\agent-sentinel.exe", "args": ["hook", "claude-code"]},
            {"type": "command", "command": "/usr/bin/agent-sentinel", "args": ["hook", "claude-code"]},
            {"type": "command", "command": "uvx agent-sentinel@0.5.0 hook claude-code --policy p"},
            {"type": "command", "command": "uvx", "args": ["agent-sentinel==0.5.0", "hook", "claude-code"]},
            {"type": "command", "command": "pipx run agent-sentinel hook claude-code"},
            # By the name of this project's distribution too, so that uninstall takes such an entry out.
            {"type": "command", "command": "uvx --from agent-sentinel-mcp==0.7.0 agent-sentinel hook claude-code"},
            {"type": "command", "command": "uvx", "args": ["agent-sentinel-mcp@0.7.0", "hook", "claude-code"]},
            {"type": "command", "command": "python -m agent_sentinel.__main__ hook claude-code"},
        )
        others = (
            {"type": "command", "command": "/usr/local/bin/my-check"},
            {"type": "command", "command": "python", "args": ["hook", "claude-code"]},
            {"type": "command", "command": "agent-sentinel", "args": ["report", "audit.jsonl"]},
            {"type": "http", "url": "https://example.com"},
            "not an entry",
        )
        for handler in ours:
            self.assertTrue(cli_hook.is_our_handler(handler), handler)
        for handler in others:
            self.assertFalse(cli_hook.is_our_handler(handler), handler)

    # Entries of someone else whose command merely holds the words. Each was taken for agent-sentinel's.
    LOOK_ALIKES = (
        {"type": "command", "command": "echo agent-sentinel hook claude-code is installed"},
        {"type": "command", "command": "echo", "args": ["agent-sentinel", "hook", "claude-code"]},
        {"type": "command", "command": "my-logger.sh && agent-sentinel-lookalike hook claude-code"},
        {"type": "command", "command": "/opt/agent_sentinel.tools/notify.sh hook claude-code"},
        {"type": "command", "command": "notify --title agent-sentinel hook claude-code"},
        {"type": "command", "command": "/usr/bin/logger", "args": ["agent_sentinel", "hook", "claude-code"]},
        {"type": "command", "command": "python", "args": ["report.py", "agent-sentinel", "hook", "claude-code"]},
        {"type": "command", "command": "python -c pass agent_sentinel hook claude-code"},
        {"type": "command", "command": "python -m other agent_sentinel hook claude-code"},
        {"type": "command", "command": "node agent-sentinel hook claude-code"},
        {"type": "command", "command": "uvx other-tool agent-sentinel hook claude-code"},
        {"type": "command", "command": "uvx --from git+https://example.com/x agent-sentinel hook claude-code"},
        {"type": "command", "command": "agent-sentinel report hook claude-code"},
        {"type": "command", "command": "agent-sentinel", "args": ["hook", "install", "claude-code"]},
        {"type": "command", "command": "agent-sentinel hook"},
        {"type": "command", "command": ""},
        {"type": "command", "command": "agent-sentinel", "args": [5, None, "hook", "claude-code"]},
    )

    def test_an_entry_that_only_holds_the_words_is_not_ours(self):
        for handler in self.LOOK_ALIKES:
            with self.subTest(handler=handler):
                self.assertFalse(cli_hook.is_our_handler(handler))

    def test_every_form_an_install_has_written_is_ours(self):
        """Every version wrote the same form: this Python, -I or not, -m agent_sentinel, then the options of
        that version. The options changed; the words that start the hook did not."""
        from agent_sentinel.wrapping import ISOLATED_MODULE, PLAIN_MODULE

        self.assertEqual((ISOLATED_MODULE, PLAIN_MODULE), (["-I", "-m", "agent_sentinel"], ["-m", "agent_sentinel"]))
        pythons = (sys.executable, "C:\\Program Files\\Python 3.13\\python.exe", "/usr/bin/python3",
                   "/home/me/.venv/bin/python3.12", "C:\\Users\\me\\miniconda3\\pythonw.exe")
        options = ([], ["--no-log-args"], ["--audit-key-file", "k.key", "--audit-required"],
                   ["--audit-max-bytes", "1000000"])
        for python in pythons:
            for isolated in (True, False):
                for more in options:
                    written = cli_hook.hook_handler(python, isolated, "p.json", "a.jsonl", "state")
                    written["args"] += more
                    by_0_5 = {"type": "command", "command": python, "timeout": 60, "onFailure": "block",
                              "args": [*(ISOLATED_MODULE if isolated else PLAIN_MODULE), "hook", "claude-code",
                                       "--policy", "p.json", "--audit", "a.jsonl", "--state-dir", "state", *more]}
                    with self.subTest(python=python, isolated=isolated, more=more):
                        self.assertEqual(written, by_0_5)
                        self.assertTrue(cli_hook.is_our_handler(written))
        # Written by hand as one command line, with a Python whose path has a space in it.
        for command in ('"C:\\Program Files\\Python313\\python.exe" -I -m agent_sentinel hook claude-code --policy p',
                        "'/opt/my python/bin/python3' -I -m agent_sentinel hook claude-code",
                        "py -3.12 -m agent_sentinel hook claude-code", "python3 -B -X utf8 -m agent_sentinel hook "
                        "claude-code"):
            with self.subTest(command=command):
                self.assertTrue(cli_hook.is_our_handler({"type": "command", "command": command}))

    def test_installing_again_keeps_an_entry_that_only_holds_the_words(self):
        mine = [{"matcher": "*", "hooks": [handler]} for handler in self.LOOK_ALIKES]
        self.place({"hooks": {"PreToolUse": list(mine), "Stop": list(mine)}})
        for _ in range(2):
            code, _, err = self.install("--settings", self.settings, "--apply")
            self.assertEqual(code, 0, err)
            hooks = json.loads(self.settings.read_text(encoding="utf-8"))["hooks"]
            self.assertEqual(hooks["Stop"], mine)
            self.assertEqual(hooks["PreToolUse"][:-1], mine)
            self.assertEqual(len(self.our_handlers({"hooks": {"PreToolUse": hooks["PreToolUse"]}})), 1)

    def test_a_group_shared_with_another_hook_keeps_the_other_hook(self):
        ours = {"type": "command", "command": "python -m agent_sentinel hook claude-code"}
        mine = {"type": "command", "command": "my-check"}
        merged = cli_hook.merged_hooks({"PreToolUse": [{"matcher": "*", "hooks": [ours, mine]}]},
                                       cli_hook.hook_groups(ours))
        self.assertEqual(merged["PreToolUse"][0], {"matcher": "*", "hooks": [mine]})
        self.assertEqual(merged["PreToolUse"][1]["hooks"], [ours])


class WhatInstallSaysAboutClaudeCodesOwnTools(InstallTest):
    def header(self, policy):
        self.policy = self.write("policy.json", policy)
        code, out, err = self.install()
        self.assertEqual(code, 0, err)
        return out.split("Add this to", 1)[0]

    def test_a_policy_written_for_mcp_servers_is_warned_about_every_tool_it_blocks(self):
        header = self.header({"default": "block", "tools": {"mcp__github__*": "allow", "Read": "allow"}})
        (warning,) = [line for line in header.splitlines() if "the policy blocks Claude Code's own tools" in line]
        for tool in ("Bash", "ToolSearch", "Skill", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "TaskOutput",
                     "TaskStop", "EnterPlanMode", "ExitPlanMode", "AskUserQuestion", "Monitor"):
            self.assertIn(f" {tool}", warning)
        self.assertNotIn(" Read,", warning)
        (note,) = [line for line in header.splitlines() if "the policy also refuses" in line]
        self.assertIn("EnterWorktree, ExitWorktree, LSP, CronCreate, CronDelete, CronList, SendMessage, ListAgents",
                      note)
        self.assertEqual(set(cli_hook.BUILT_IN_TOOLS) & set(cli_hook.OTHER_BUILT_IN_TOOLS), set())

    def test_the_hook_templates_decide_each_tool_install_knows_and_get_no_warning(self):
        from agent_sentinel import Policy, templates

        for name in ("claude-code", "claude-code-strict"):
            with self.subTest(template=name):
                document = templates.template(name)
                header = self.header(document)
                self.assertNotIn("the policy blocks Claude Code's own tools", header)
                self.assertNotIn("warning(s)", header)
                self.assertIn("Note: the policy also refuses EnterWorktree, ExitWorktree, LSP,", header)
                policy = Policy.from_dict(document)
                for tool in cli_hook.BUILT_IN_TOOLS:
                    self.assertNotEqual(policy.tool_level_action(tool), "block", tool)
                for tool in ("ToolSearch", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "TaskStop", "KillShell",
                             "EnterPlanMode", "Skill", "TaskOutput", "BashOutput"):
                    self.assertEqual(policy.tool_level_action(tool), "allow", tool)
                # What brings text in is labelled on purpose; what does neither says so with no labels.
                for tool in ("Skill", "TaskOutput", "BashOutput", "ToolSearch", "Bash", "PowerShell"):
                    self.assertEqual(set(policy.tool_labels(tool)), {"private"}, tool)
                for tool in ("TaskCreate", "TaskStop", "EnterPlanMode"):
                    self.assertEqual(set(policy.tool_labels(tool)), set(), tool)
                for tool in cli_hook.OTHER_BUILT_IN_TOOLS:
                    self.assertEqual(policy.tool_level_action(tool), "block", tool)

    def test_the_monitor_note_does_not_ask_for_labels_that_are_there(self):
        labelled = {"default": "block", "tools": {"Monitor": {"action": "ask", "labels": ["untrusted", "sink"]}}}
        header = self.header(labelled)
        self.assertIn("Note: the policy lets the agent use Monitor, whose streamed events no hook can scan.", header)
        self.assertNotIn("Label it", header)
        for labels in ([], ["untrusted"], ["sink"]):
            header = self.header({"default": "block", "tools": {"Monitor": {"action": "ask", "labels": labels}}})
            self.assertIn('no hook can scan. Label it "untrusted" and "sink" for the flow rules, or block it.', header)
        self.assertNotIn("Monitor, whose", self.header({"default": "block", "tools": {"Read": "allow"}}))

    def test_it_says_what_happens_when_the_policy_file_changes_during_a_session(self):
        header = self.header(POLICY)
        self.assertIn("If the policy file changes during a session, that session's calls are refused until a new "
                      "session starts (hook.policy_changes).", header)
        header = self.header({**POLICY, "hook": {"policy_changes": "audit"}})
        self.assertIn('is only recorded, and applies at once (hook.policy_changes is "audit")', header)

    def test_the_two_hook_settings_share_one_heading_whichever_of_them_prints(self):
        """Both lines stand under "Settings:". Whichever is printed first carries the heading, so a policy
        that leaves hook.config_changes at its default never prints an indented line with nothing above it."""
        for section in ({}, {"config_changes": "audit"}, {"policy_changes": "audit"},
                        {"config_changes": "audit", "policy_changes": "audit"},
                        {"config_changes": "block"}, {"config_changes": "block", "policy_changes": "audit"}):
            with self.subTest(hook=section):
                lines = self.header({**POLICY, "hook": section}).splitlines()
                settings = [line for line in lines if "hook.config_changes" in line or "hook.policy_changes" in line]
                self.assertTrue(settings)
                self.assertTrue(settings[0].startswith("Settings:      "), settings[0])
                for line in settings[1:]:
                    self.assertTrue(line.startswith(" " * 15), line)


class TheCommandClaudeCodeRuns(InstallTest):
    """`hook claude-code` starts anew for every event, so it loads only what answering one needs."""

    EVENT = {"session_id": "s", "transcript_path": "/t.jsonl", "cwd": "/p", "hook_event_name": "PreToolUse",
             "tool_name": "Read", "tool_use_id": "t",
             "tool_input": {"file_path": "notes.txt"}, "permission_mode": "default"}

    def run_event(self, *words, event=None, code=None):
        """Answer one event in a new Python; return (exit code, stdout, stderr)."""
        import subprocess

        from support import ROOT

        command = [sys.executable, *(("-c", code) if code else ("-m", "agent_sentinel")), "hook", "claude-code",
                   "--policy", str(self.policy), "--state-dir", str(self.folder / "state"), *words]
        environment = {**os.environ, "PYTHONPATH": str(ROOT)}
        done = subprocess.run(command, input=json.dumps(event or self.EVENT).encode("utf-8"), capture_output=True,
                              timeout=120, env=environment)
        return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")

    def test_an_event_does_not_load_the_other_commands(self):
        code = ("import sys\n"
                "from agent_sentinel.__main__ import main\n"
                "status = main(sys.argv[1:])\n"
                "loaded = sorted(name.split('.')[1] for name in sys.modules if name.startswith('agent_sentinel.'))\n"
                "print(' '.join(loaded), file=sys.stderr)\n"
                "sys.exit(status)\n")
        status, out, err = self.run_event(code=code)
        self.assertEqual((status, out), (0, ""), err)
        loaded = set(err.split())
        self.assertLessEqual({"cli_hook", "claude_hooks", "firewall", "policy", "hook_state"}, loaded)
        for module in ("mcp_proxy", "cli_doctor", "cli_wrap", "cli_init", "launch", "containment", "control_plane",
                       "clients", "config_file", "wrapping", "bridge", "pins", "server_probe"):
            self.assertNotIn(module, loaded)

    # What answering one plain PreToolUse event loads, of the package: the budget. A module added here is
    # loaded, and where there is no bytecode compiled, at every call Claude Code makes: add one only when the
    # answer to every event needs it, and import it inside the function that needs it otherwise.
    LOADED_FOR_A_PLAIN_CALL = frozenset({
        "__main__", "arguments_check", "audit_chain", "auditlog", "claude_hooks", "cli_common", "cli_hook", "commands", "detector",
        "digests", "errors", "filelock", "firewall", "home", "hook_state", "jsonutil", "leaks", "matchers", "policy", "policy_errors",
        "server_env", "session", "session_limits", "shortened_options", "stderr_lines", "tail_scan", "templates",
        "textutil", "wallets"})  # server_env: the secret guard reads which variables hold a secret
    # (server_env.secret_values); arguments_check: it also reads JSON text inside a string argument, decoded;
    # wallets: it looks for seed phrases and wallet keys in every call; errors (0.72): CommandError, which home and
    # jsonutil raise, in a module of its own with no imports, so that they need not load cli_common for it
    # Standard-library modules that are slow to load and that no plain call needs.
    NEVER_FOR_A_PLAIN_CALL = ("asyncio", "concurrent", "decimal", "difflib", "email", "getpass", "http", "logging",
                              "multiprocessing", "selectors", "socket", "ssl", "subprocess", "unittest")

    def test_a_plain_call_loads_the_modules_of_the_budget_and_no_others(self):
        code = ("import sys\n"
                "from agent_sentinel.__main__ import main\n"
                "status = main(sys.argv[1:])\n"
                "print(' '.join(sorted(sys.modules)), file=sys.stderr)\n"
                "sys.exit(status)\n")
        for event in (self.EVENT, {**self.EVENT, "tool_use_id": "t2", "tool_input": {"file_path": "other.txt"}}):
            status, out, err = self.run_event(code=code, event=event)  # the first call of a session, and the next
            self.assertEqual((status, out), (0, ""), err)
            loaded = set(err.split())
            ours = {name.split(".", 1)[1] for name in loaded if name.startswith("agent_sentinel.")}
            self.assertEqual(sorted(ours - self.LOADED_FOR_A_PLAIN_CALL), [], "loaded, and not in the budget")
            self.assertEqual(sorted(self.LOADED_FOR_A_PLAIN_CALL - ours), [], "in the budget, and no longer loaded")
            self.assertEqual(sorted(name for name in self.NEVER_FOR_A_PLAIN_CALL if name in loaded), [])
            if digests.sha256.__module__ != "_hashlib":  # a Python with the built-in hashes: no OpenSSL either
                self.assertEqual(sorted({"hashlib", "_hashlib", "hmac", "secrets"} & loaded), [])

    def test_it_answers_as_through_the_whole_command_line(self):
        denied = {**self.EVENT, "tool_name": "Write"}
        status, out, err = self.run_event(event=denied)
        self.assertEqual(status, 0, err)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        # Words it does not know end with exit code 2, which blocks; so does a missing --policy.
        self.assertEqual(self.run_event("--no-such-option")[0], 2)
        self.assertEqual(run_cli("hook", "claude-code", "--state-dir", self.folder / "state", stdin=b"{}")[0], 2)
        code, out, _ = run_cli("hook", "claude-code", "--help")
        self.assertEqual(code, 0)
        self.assertIn("usage: agent-sentinel hook claude-code", out)
        self.assertIn("--audit-required", out)


class AManagedInstall(InstallTest):
    """`hook install --managed --out FILE`: the hooks as a managed-settings file, for an administrator to place."""

    def managed(self, *args, out=None):
        out = self.folder / "handover" / "managed-settings.json" if out is None else out
        out.parent.mkdir(parents=True, exist_ok=True)
        return (*self.install("--managed", "--out", out, *args), out)

    def test_it_writes_the_hooks_and_nothing_else_to_the_file_it_is_given(self):
        code, out, err, path = self.managed()
        self.assertEqual(code, 0, err)
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(list(document), ["hooks"])
        handler = cli_hook.hook_handler(
            os.path.abspath(sys.executable), True, str(self.policy), str(self.home / "audit.jsonl"),
            str(self.home / "hook-state"))
        self.assertEqual(document["hooks"], cli_hook.hook_groups(handler))
        self.assertEqual(len(self.our_handlers(document)), len(document["hooks"]))
        self.assertIn(f"Wrote {path}", out.replace('"', ""))
        # Nothing of Claude Code's own is created or changed, and no folder of agent-sentinel's is made.
        self.assertFalse((self.user / ".claude").exists())
        self.assertFalse(self.home.exists())

    def test_it_writes_the_events_a_settings_install_writes_for_the_same_policy(self):
        """One definition (hook_groups, built once by install_claude_code) for the snippet, a settings file and
        the managed file: the skill command hook always, the prompt hook for a policy that judges prompts."""
        for policy, events in ((POLICY, 8), ({**POLICY, "hook": {"mcp_prompts": {"*": "block"}}}, 9)):
            self.policy = self.write("policy.json", policy)
            code, out, err, path = self.managed(out=self.folder / f"handover{events}" / "managed-settings.json")
            self.assertEqual(code, 0, err)
            managed = json.loads(path.read_text(encoding="utf-8"))["hooks"]
            self.assertEqual(len(managed), events)
            self.assertIn("PreSkillShellCommand", managed)
            self.assertEqual("UserPromptExpansion" in managed, events == 9)
            self.assertIn("PreSkillShellCommand (shell commands that run while a skill or a command loads) needs "
                          "v2.1.332 or later", out)
            code, out, err = self.install()
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out[out.index("{"):out.index("\nWhich file:")])["hooks"], managed)
            settings = self.folder / f"settings{events}.json"
            code, _, err = self.install("--settings", settings, "--apply")
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(settings.read_text(encoding="utf-8"))["hooks"], managed)

    def test_the_versions_install_prints_are_the_ones_doctor_judges_by(self):
        from agent_sentinel import claude_hooks, control_plane

        self.assertEqual(control_plane.EVENT_SINCE, {claude_hooks.PRE_SKILL_SHELL_COMMAND: (2, 1, 332)})
        self.assertEqual(set(control_plane.EVENT_UNCHECKED), set(control_plane.EVENT_SINCE))
        self.assertEqual(control_plane.MCP_SERVER_SINCE, (2, 1, 274))
        handler = cli_hook.hook_handler("python", True, "p", "a", "s")
        self.assertLessEqual(set(control_plane.EVENT_SINCE), set(cli_hook.hook_groups(handler)))

    def test_it_takes_the_options_that_shape_the_hook_entries(self):
        code, _, err, path = self.managed("--scan-all-results", "--no-log-args", "--audit-required",
                                          "--audit", self.folder / "logs" / "audit.jsonl")
        self.assertEqual(code, 0, err)
        hooks = json.loads(path.read_text(encoding="utf-8"))["hooks"]
        self.assertEqual(hooks["PostToolUse"][0]["matcher"], "*")
        words = hooks["PreToolUse"][0]["hooks"][0]["args"]
        self.assertIn("--no-log-args", words)
        self.assertIn("--audit-required", words)
        self.assertEqual(hooks["PreToolUse"][0]["hooks"][0]["onFailure"], "block")

    def test_it_says_where_an_administrator_must_put_the_file_on_each_system_and_why(self):
        code, out, _, _ = self.managed()
        self.assertEqual(code, 0)
        for place in ("C:\\Program Files\\ClaudeCode\\managed-settings.json",
                      "/Library/Application Support/ClaudeCode/managed-settings.json",
                      "/etc/claude-code/managed-settings.json"):
            self.assertIn(place, out)
        for words in ("An administrator must put it", "before every mod", "disableAllHooks", "built-in guard",
                      "merge the \"hooks\"", "valid JSON", "allowManagedModsOnly", "agent-sentinel doctor",
                      "HKLM\\SOFTWARE\\Policies\\ClaudeCode", "does nothing where it is"):
            self.assertIn(words, out)

    def test_it_never_overwrites_a_file(self):
        target = self.write("handover/managed-settings.json", '{"theirs": true}')
        code, out, err, _ = self.managed(out=target)
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        self.assertEqual(target.read_text(encoding="utf-8"), '{"theirs": true}')
        self.assertNotIn("Wrote", out)

    def test_it_refuses_to_write_into_a_place_claude_code_reads_managed_settings_from(self):
        from agent_sentinel import control_plane

        # The folder of this very system, spelled as that system spells paths. The refusal comes from the
        # text of the path: the folder is not looked at, and nothing is created.
        system = control_plane.managed_platform()
        separator = "\\" if system == "win32" else "/"
        folder = control_plane.MANAGED_FOLDERS[system]
        no_look = AssertionError("nothing may be looked at")
        no_write = AssertionError("nothing may be written")
        with mock.patch("agent_sentinel.cli_hook._write_managed", side_effect=no_write), \
                mock.patch("agent_sentinel.cli_hook.load_policy", side_effect=AssertionError("refused before that")), \
                mock.patch("agent_sentinel.cli_hook._resolved", side_effect=no_look):
            for name in ("managed-settings.json", "agent-sentinel.json",
                         "managed-settings.d" + separator + "agent-sentinel.json"):
                code, out, err = self.install("--managed", "--out", folder + separator + name)
                self.assertEqual(code, 2, name)
                self.assertIn("is where Claude Code reads managed settings", err)
                self.assertIn("--out", err)
                self.assertNotIn("Wrote", out)

    def test_it_refuses_the_folder_under_another_systems_spelling_of_it(self):
        """WSL names the Windows folder /mnt/c/..., macOS has its own under /System/Volumes/Data as well, and
        Windows opens a name with a space after it, or a device prefix before the path, as the same folder."""
        from test_doctor_checks import WhereClaudeCodeReadsManagedSettings

        no_look = AssertionError("nothing may be looked at")
        no_write = AssertionError("nothing may be written")
        with mock.patch("agent_sentinel.cli_hook._write_managed", side_effect=no_write), \
                mock.patch("agent_sentinel.cli_hook.load_policy", side_effect=AssertionError("refused before that")), \
                mock.patch("agent_sentinel.cli_hook._resolved", side_effect=no_look):
            for path in WhereClaudeCodeReadsManagedSettings.OTHER_SPELLINGS:
                with self.subTest(path=path):
                    code, out, err = self.install("--managed", "--out", path)
                    self.assertEqual(code, 2)
                    # (On Windows itself a device prefix is refused as such, before the folder is asked about.)
                    self.assertTrue("is where Claude Code reads managed settings" in err
                                    or "is a network or device path" in err, err)
                    self.assertNotIn("Wrote", out)

    @unittest.skipUnless(sys.platform == "win32", "network and device paths are a Windows matter")
    def test_on_windows_a_network_or_device_path_is_refused_without_a_look(self):
        """Either can be another spelling of the managed folder, and looking at one signs in to that machine."""
        no_look = AssertionError("nothing may be looked at")
        with mock.patch("agent_sentinel.cli_hook._resolved", side_effect=no_look):
            for path in ("\\\\?\\C:\\Program Files\\ClaudeCode\\managed-settings.json",
                         "\\\\.\\C:\\Program Files\\ClaudeCode\\managed-settings.json",
                         "\\\\localhost\\C$\\Program Files\\ClaudeCode\\managed-settings.json",
                         "//server.example/share/managed-settings.json"):
                code, out, err = self.install("--managed", "--out", path)
                self.assertEqual(code, 2, path)
                self.assertIn("is a network or device path", err)
                self.assertNotIn("Wrote", out)

    def test_a_link_that_leads_into_such_a_place_is_refused_too(self):
        from agent_sentinel import control_plane

        system = control_plane.managed_platform()
        inside = control_plane.MANAGED_FOLDERS[system] + ("\\" if system == "win32" else "/") + "managed-settings.json"
        with mock.patch("agent_sentinel.cli_hook._resolved", return_value=inside):
            code, _, err, path = self.managed()
        self.assertEqual(code, 2)
        self.assertIn("is where Claude Code reads managed settings", err)
        self.assertFalse(path.exists())

    def test_managed_and_out_go_together_and_not_with_a_settings_file(self):
        out = self.folder / "managed-settings.json"
        for words, said in ((("--managed",), "--managed needs --out FILE"),
                            (("--out", out), "--out is the file of --managed"),
                            (("--managed", "--out", out, "--settings", self.settings), "--settings"),
                            (("--managed", "--out", out, "--settings", self.settings, "--apply"), "--settings"),
                            (("--managed", "--out", ""), "--managed needs --out FILE")):
            code, printed, err = self.install(*words)
            self.assertEqual(code, 2, words)
            self.assertIn(said, err)
            self.assertNotIn("Wrote", printed)
        self.assertFalse(out.exists())
        self.assertFalse(self.settings.exists())

    def test_the_folder_of_the_file_must_be_there(self):
        code, _, err = self.install("--managed", "--out", self.folder / "missing" / "managed-settings.json")
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)
        self.assertFalse((self.folder / "missing").exists())

    def test_a_policy_that_does_not_load_writes_nothing(self):
        self.write("policy.json", "{not json")
        code, _, _, path = self.managed()
        self.assertEqual(code, 2)
        self.assertFalse(path.exists())

    def test_it_warns_when_the_python_the_hooks_run_can_be_changed_by_this_account(self):
        code, out, _, _ = self.managed()
        self.assertNotIn("this account can change", out)  # the stand-in installation: nothing of it is there
        IsolatedHomeTest.install(self)  # the installation now exists, in this account's own folder
        code, out, _, _ = self.managed(out=self.folder / "second" / "managed-settings.json")
        self.assertEqual(code, 0)
        self.assertIn("Warning: this account can change the installation the hooks run", out)
        self.assertIn("A hardened install", out)

    def test_doctor_reads_what_it_wrote_as_hooks_in_managed_settings(self):
        """The file is in the form doctor looks for: put where the stand-in for the system's folder is, the
        hooks are found there."""
        _, _, _, path = self.managed(out=self.managed_folder / "managed-settings.json")
        (self.user / ".claude").mkdir()
        code, out, err = run_cli("doctor", "--format", "json")
        self.assertEqual(code, 0, err)
        lines = [line["text"] for line in json.loads(out)["claude_code"] if line["level"] == "ok"]
        self.assertEqual(len(lines), 1)
        self.assertIn(f"agent-sentinel's hooks are in managed settings (the managed settings file {path})", lines[0])


class ScanningNetworkOutput(InstallTest):
    """--scan-network-output: a second PostToolUse entry for the shell tools, run with --only-network-output."""

    def hooks(self, *args):
        code, out, err = self.install(*args)
        self.assertEqual(code, 0, err)
        return json.loads(out[out.index("{"):out.index("\nWhich file:")])["hooks"], out

    def test_it_adds_an_entry_for_the_shell_tools_that_scans_network_output_only(self):
        hooks, out = self.hooks("--scan-network-output")
        handler = hooks["PreToolUse"][0]["hooks"][0]
        for event in ("PostToolUse", "PostToolUseFailure"):
            with self.subTest(event=event):
                first, second = hooks[event]
                self.assertEqual(first, {"matcher": cli_hook.RESULTS_MATCHER, "hooks": [handler]})
                self.assertEqual(second["matcher"], "Bash|PowerShell")
                self.assertEqual(second["hooks"], [{**handler, "args": [*handler["args"], "--only-network-output"]}])
        for event in ("SessionStart", "PreToolUse", "Elicitation", "ConfigChange", "PreSkillShellCommand"):
            self.assertEqual(len(hooks[event]), 1, event)
        self.assertIn("MCP resources and what a Bash or PowerShell command that talks to another machine prints)", out)
        hooks, out = self.hooks("--scan-network-output", "--scan-subagent-reports")
        self.assertEqual(hooks["PostToolUse"][0]["matcher"], cli_hook.SUBAGENT_RESULTS_MATCHER)
        self.assertEqual(hooks["PostToolUse"][1]["matcher"], "Bash|PowerShell")
        self.assertIn("MCP resources, subagent reports and what a Bash", out)

    def test_without_it_nothing_changes(self):
        hooks, out = self.hooks()
        self.assertEqual(len(hooks["PostToolUse"]), 1)
        self.assertIn("(WebFetch, WebSearch, mcp__*, MCP resources).", out)

    def test_it_does_not_go_with_scan_all_results_or_another_host(self):
        code, _, err = self.install("--scan-network-output", "--scan-all-results")
        self.assertNotEqual(code, 0)
        self.assertIn("--scan-all-results scans every output already", err)
        code, _, err = run_cli("hook", "install", "codex", "--policy", self.policy, "--scan-network-output")
        self.assertNotEqual(code, 0)
        self.assertIn("--scan-network-output is for claude-code only", err)

    def test_applied_it_is_ours_doctor_calls_it_unweakened_and_installing_without_it_takes_it_out(self):
        self.place()
        code, _, err = self.install("--settings", self.settings, "--apply", "--scan-network-output")
        self.assertEqual(code, 0, err)
        written = json.loads(self.settings.read_text(encoding="utf-8"))
        self.assertEqual(len(self.our_handlers(written)), 10)
        code, out, err = run_cli("doctor", "--format", "json")
        texts = [line["text"] for line in json.loads(out)["claude_code"]]
        self.assertFalse([text for text in texts if "weakened" in text], texts)
        self.assertIn("Nothing to change", self.install("--settings", self.settings, "--scan-network-output")[1])
        self.install("--settings", self.settings, "--apply")
        written = json.loads(self.settings.read_text(encoding="utf-8"))
        self.assertEqual(len(self.our_handlers(written)), 8)
        self.assertEqual(len(written["hooks"]["PostToolUse"]), 1)

    def test_the_hook_command_takes_the_option(self):
        args = cli_hook.event_parser().parse_args(["--policy", "p.json", "--only-network-output"])
        self.assertTrue(args.only_network_output)
        self.assertFalse(cli_hook.event_parser().parse_args(["--policy", "p.json"]).only_network_output)


class TheEventsAddedIn07(InstallTest):
    def hooks(self, policy=None):
        if policy is not None:
            self.policy = self.write("policy.json", policy)
        code, out, err = self.install()
        self.assertEqual(code, 0, err)
        return json.loads(out[out.index("{"):out.index("\nWhich file:")])["hooks"], out

    def test_the_skill_command_hook_is_installed_for_both_shells_and_blocks_when_it_fails(self):
        hooks, out = self.hooks()
        (group,) = hooks["PreSkillShellCommand"]
        self.assertEqual(group["matcher"], "Bash|PowerShell")
        # The same handler as every other event: a command hook that blocks when it cannot run.
        self.assertEqual(group["hooks"], hooks["PreToolUse"][0]["hooks"])
        self.assertEqual((group["hooks"][0]["type"], group["hooks"][0]["onFailure"]), ("command", "block"))
        self.assertIn("PreSkillShellCommand (shell commands that run while a skill or a command loads) needs "
                      "v2.1.332 or later", out)

    def test_prompt_expansions_are_installed_only_for_a_policy_that_judges_them(self):
        hooks, out = self.hooks()
        self.assertNotIn("UserPromptExpansion", hooks)
        self.assertNotIn("UserPromptExpansion", out)
        hooks, out = self.hooks({**POLICY, "hook": {"mcp_prompts": {"*": "block"}}})
        self.assertEqual(hooks["UserPromptExpansion"], [{"matcher": "*", "hooks": hooks["PreToolUse"][0]["hooks"]}])
        self.assertIn("UserPromptExpansion is installed because the policy has hook.mcp_prompts", out)
        self.assertIn("Its text is not seen by the hook", out)

    def test_prompt_values_are_installed_only_for_a_flow_with_user_values_and_never_block(self):
        from agent_sentinel import control_plane

        hooks, out = self.hooks()
        self.assertNotIn("UserPromptSubmit", hooks)
        flow = {"after": ["untrusted"], "then": "sink", "action": "ask", "args_from_marked": ["to"]}
        hooks, _ = self.hooks({**POLICY, "flows": [flow]})
        self.assertNotIn("UserPromptSubmit", hooks)
        hooks, out = self.hooks({**POLICY, "flows": [{**flow, "user_values": "first_message"}]})
        (group,) = hooks["UserPromptSubmit"]
        (handler,) = group["hooks"]
        blocking = hooks["PreToolUse"][0]["hooks"][0]
        self.assertNotIn("onFailure", handler)  # a hook that fails must not refuse the user's prompt
        self.assertEqual(handler, {key: value for key, value in blocking.items() if key != "onFailure"})
        self.assertIn("UserPromptSubmit is installed because a flow rule has user_values", out)
        # doctor does not call the entry weak for it; under any other event it would.
        self.assertFalse([problem for problem in control_plane.entry_problems(handler, event="UserPromptSubmit")
                          if "onFailure" in problem])
        self.assertTrue([problem for problem in control_plane.entry_problems(handler, event="PreToolUse")
                         if "onFailure" in problem])

    def test_every_event_installed_is_one_the_hook_answers(self):
        from agent_sentinel import claude_hooks

        handler = cli_hook.hook_handler("python", True, "p", "a", "s")
        groups = cli_hook.hook_groups(handler, prompt_expansions=True, prompt_values=True)
        self.assertEqual(set(groups), set(claude_hooks.HANDLED_EVENTS))
        self.assertEqual(set(cli_hook.hook_groups(handler)),
                         set(claude_hooks.HANDLED_EVENTS) - {"UserPromptExpansion", "UserPromptSubmit"})

    def test_applying_adds_them_and_installing_again_changes_nothing(self):
        self.policy = self.write("policy.json", {**POLICY, "hook": {"mcp_prompts": {"*": "block"}}})
        self.place()
        code, _, err = self.install("--settings", self.settings, "--apply")
        self.assertEqual(code, 0, err)
        written = json.loads(self.settings.read_text(encoding="utf-8"))
        self.assertEqual(len(self.our_handlers(written)), 9)
        self.assertEqual(written["hooks"]["Stop"], EXISTING["hooks"]["Stop"])
        self.assertIn("PreSkillShellCommand", written["hooks"])
        self.assertIn("UserPromptExpansion", written["hooks"])
        code, out, _ = self.install("--settings", self.settings, "--apply")
        self.assertIn("Nothing to change", out)
        # A policy that no longer judges prompts: installing again takes the entry out with the old ones.
        self.policy = self.write("policy.json", POLICY)
        self.install("--settings", self.settings, "--apply")
        written = json.loads(self.settings.read_text(encoding="utf-8"))
        self.assertEqual(len(self.our_handlers(written)), 8)
        self.assertNotIn("UserPromptExpansion", written["hooks"])
        self.assertEqual(written["hooks"]["Stop"], EXISTING["hooks"]["Stop"])

    def test_an_entry_of_ours_under_an_event_no_longer_installed_is_taken_out_and_others_are_kept(self):
        handler = cli_hook.hook_handler("python", True, "p", "a", "s")
        theirs = {"matcher": "*", "hooks": [{"type": "command", "command": "/usr/local/bin/my-check"}]}
        existing = {
            "UserPromptExpansion": [{"matcher": "*", "hooks": [handler]}, theirs],
            "Stop": [{"hooks": [handler]}],
            "Notification": "not a list, and not ours to read",
        }
        merged = cli_hook.merged_hooks(existing, cli_hook.hook_groups(handler))
        self.assertEqual(merged["UserPromptExpansion"], [theirs])
        self.assertNotIn("Stop", merged)  # nothing else was under it
        self.assertEqual(merged["Notification"], existing["Notification"])

    def test_a_policy_with_sources_is_told_which_claude_code_it_needs(self):
        _, out = self.hooks()
        self.assertNotIn('Rules with "sources"', out)
        _, out = self.hooks({"default": "block", "tools": {"mcp__github__*": {"action": "allow",
                                                                             "sources": ["user"]}}})
        self.assertIn('Rules with "sources" need v2.1.274 or later', out)


class ACheckThatRunsPastItsDeadline(IsolatedHomeTest):
    """A check that takes longer than the hook's deadline ends in the host's own refusal, written by the hook itself.

    Each hook runs in a new Python with a stand-in for the firewall's check that is slow on purpose, and a
    deadline of two seconds: the refusal must come long before the host's timeout, whatever the check does.
    The audit record of the refusal gets a quarter of the deadline (cli_hook.Deadline._recorded): one second
    left a quarter too short for a cold Python on a busy Windows runner to write a new log's first record.
    """

    # The refusal's audit record gets a quarter of it (Deadline._recorded): a second, which a busy Windows
    # runner needs.
    SECONDS = 4.0
    # Far below the 45 seconds and more between a deadline and the host's timeout: on a busy machine the refusal
    # waits for one step of the check to end, and the start of Python is not counted.
    WITHIN_SECONDS = 20
    # What the stand-in check does instead of checking.
    SLOW = {
        "sleep": "    time.sleep(60)\n",
        # Pure Python that never waits: the watchdog must stop it to have the interpreter for itself.
        "busy": "    while True:\n        pass\n",
        # One that swallows the interruption and then allows the call: its answer must never be written.
        "stubborn": ("    try:\n        time.sleep(5)\n    except BaseException:\n        pass\n"
                     "    return firewall.Decision(True, 'allowed by the stand-in')\n"),
    }

    def setUp(self):
        super().setUp()
        self.policy = self.write("policy.json", {"default": "allow"})
        self.audit = self.folder / "audit.jsonl"

    def late_command(self, host, slow="sleep", words=(), audit=True):
        """The words that start `hook host` in a new Python, with the short deadline and the slow stand-in check."""
        code = ("import sys, time\n"
                "from agent_sentinel import cli_hook, firewall, hosts\n"
                f"cli_hook.DEADLINE_SECONDS = {self.SECONDS}\n"
                f"hosts.deadline_of = lambda adapter, name: {self.SECONDS}\n"
                "def slow(self, *args, **kwargs):\n" + self.SLOW[slow] +
                "firewall.Firewall.check_call = slow\n"
                "firewall.Firewall.check_result = slow\n"
                "from agent_sentinel.__main__ import main\n"
                "sys.exit(main(sys.argv[1:]))\n")
        return [sys.executable, "-c", code, "hook", host, "--policy", str(self.policy),
                *(("--audit", str(self.audit)) if audit else ()), "--state-dir", str(self.folder / "state"), *words]

    def run_late(self, host, event, slow="sleep", words=()):
        """Answer one event of `host` with a check that is slow on purpose; return (exit code, stdout, seconds)."""
        import subprocess
        import time

        from support import ROOT

        started = time.monotonic()
        done = subprocess.run(self.late_command(host, slow, words), input=json.dumps(event).encode("utf-8"),
                              capture_output=True, timeout=120, env={**os.environ, "PYTHONPATH": str(ROOT)})
        seconds = time.monotonic() - started
        self.assertLess(seconds, self.WITHIN_SECONDS)
        return done.returncode, done.stdout.decode("utf-8"), seconds

    def run_with_an_open_stdin(self, command, sent=b"", environment=None):
        """Start a hook with a stdin that is given `sent` and then never closed: (exit code, stdout, stderr)."""
        import subprocess

        from support import ROOT

        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env={**os.environ, "PYTHONPATH": str(ROOT), **(environment or {})})
        try:
            if sent:
                process.stdin.write(sent)
                process.stdin.flush()
            try:
                process.wait(self.WITHIN_SECONDS)
            except subprocess.TimeoutExpired:
                self.fail(f"the hook was still waiting for its event after {self.WITHIN_SECONDS} seconds")
            return process.returncode, process.stdout.read().decode("utf-8"), process.stderr.read().decode("utf-8")
        finally:
            process.kill()
            process.wait()
            for pipe in (process.stdin, process.stdout, process.stderr):
                with contextlib.suppress(OSError):
                    pipe.close()

    def late_record(self, ref):
        """The one audit record of the refusal: it names the deadline as the reason, and carries the ref given."""
        from support import audit_records

        late = [record for record in audit_records(self.audit) if cli_hook.LATE_REASON in record.get("reason", "")]
        self.assertEqual(len(late), 1, late)
        record = late[0]
        self.assertEqual((record["action"], record["rule"], record["ref"]), ("block", "hook_failed", ref))
        self.assertIn(f"it was still running after {self.SECONDS:g} seconds", record["reason"])
        return record

    def ref_in(self, text):
        import re

        found = re.findall(r"\(ref ([0-9a-f]{8})\)", text)
        self.assertTrue(found, text)
        return found[-1]

    CLAUDE_CODE_CALL = {"session_id": "s", "transcript_path": "/t.jsonl", "cwd": "/p", "hook_event_name": "PreToolUse",
                        "tool_name": "Read", "tool_use_id": "t1", "tool_input": {"file_path": "notes.txt"},
                        "permission_mode": "default"}

    def test_a_claude_code_call_whose_check_runs_late_is_denied_however_the_check_is_slow(self):
        for slow in ("sleep", "busy"):
            with self.subTest(slow=slow):
                status, out, _ = self.run_late("claude-code", {**self.CLAUDE_CODE_CALL, "tool_use_id": slow}, slow)
                self.assertEqual(status, 2)
                answer = json.loads(out)["hookSpecificOutput"]
                self.assertEqual(answer["permissionDecision"], "deny")
                self.assertRegex(answer["permissionDecisionReason"],
                                 r"^Blocked by agent-sentinel: the call could not be checked, so it was not made "
                                 r"\(ref [0-9a-f]{8}\)$")
                self.assertEqual(self.late_record(self.ref_in(out))["call_id"], slow)
                self.audit.unlink()

    def test_only_the_refusal_is_written_when_the_check_ends_after_the_deadline(self):
        status, out, _ = self.run_late("claude-code", self.CLAUDE_CODE_CALL, "stubborn")
        self.assertEqual(status, 2)
        self.assertEqual(len(out.splitlines()), 1, out)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.late_record(self.ref_in(out))

    def test_a_claude_code_output_whose_check_runs_late_stops_the_agent(self):
        event = {**self.CLAUDE_CODE_CALL, "hook_event_name": "PostToolUse", "tool_name": "mcp__web__fetch",
                 "tool_response": [{"type": "text", "text": "the page"}]}
        status, out, _ = self.run_late("claude-code", event)
        self.assertEqual(status, 0)
        answer = json.loads(out)
        self.assertEqual((answer["continue"], answer["decision"]), (False, "block"))
        self.assertNotIn("the page", out)
        self.late_record(self.ref_in(out))

    def test_each_other_host_answers_a_late_check_with_its_own_refusal(self):
        gemini = {"session_id": "s1", "transcript_path": "/tmp/chat.json", "cwd": "/project",
                  "timestamp": "2026-12-04T10:00:00.000Z", "hook_event_name": "BeforeTool",
                  "tool_name": "read_file", "tool_input": {"file_path": "notes.txt"}}
        copilot = {"sessionId": "sess_1", "timestamp": 1704614400000, "cwd": "/workspace", "toolName": "view",
                   "toolArgs": {"path": "notes.txt"}}
        codex = {"session_id": "thr_123", "turn_id": "turn_1", "transcript_path": None, "cwd": "/workspace",
                 "model": "gpt-test", "permission_mode": "default", "hook_event_name": "PreToolUse",
                 "tool_name": "Bash", "tool_use_id": "call_1", "tool_input": {"command": "ls"}}
        cursor = {"conversation_id": "conv_1", "generation_id": "gen_1", "model": "m", "model_id": "m",
                  "cursor_version": "3.18.0", "workspace_roots": ["/project"], "transcript_path": None,
                  "hook_event_name": "preToolUse", "tool_name": "Read", "tool_input": {"file_path": "notes.txt"},
                  "tool_use_id": "call_1", "cwd": "/project", "agent_message": "working"}
        cases = (
            ("gemini", gemini, (), 2, lambda answer: answer["decision"] == "deny"),
            ("copilot", copilot, ("--event", "preToolUse"), 0, lambda answer: answer["permissionDecision"] == "deny"),
            ("codex", codex, (), 0, lambda answer: answer["hookSpecificOutput"]["permissionDecision"] == "deny"),
            ("cursor", cursor, (), 2, lambda answer: answer["permission"] == "deny"),
        )
        for host, event, words, expected, denies in cases:
            with self.subTest(host=host):
                status, out, _ = self.run_late(host, event, words=words)
                self.assertEqual(status, expected, out)
                answer = json.loads(out)
                self.assertTrue(denies(answer), answer)
                self.assertEqual(self.late_record(self.ref_in(out))["server"], host)
                self.audit.unlink()

    def test_a_result_another_host_could_not_check_in_time_is_not_passed_on(self):
        gemini = {"session_id": "s1", "transcript_path": "/tmp/chat.json", "cwd": "/project",
                  "timestamp": "2026-12-04T10:00:00.000Z", "hook_event_name": "AfterTool",
                  "tool_name": "web_fetch", "tool_input": {"prompt": "https://example.com"},
                  "tool_response": {"llmContent": "the page", "returnDisplay": "the page"}}
        copilot = {"sessionId": "sess_1", "timestamp": 1704614400000, "cwd": "/workspace", "toolName": "web_fetch",
                   "toolArgs": {"url": "https://example.com"},
                   "toolResult": {"resultType": "success", "textResultForLlm": "the page"}}
        for host, event, words in (("gemini", gemini, ()), ("copilot", copilot, ("--event", "postToolUse"))):
            with self.subTest(host=host):
                _, out, _ = self.run_late(host, event, words=words)
                self.assertNotIn("the page", out)
                self.assertIn("what the tool returned could not be checked", out)
                self.late_record(self.ref_in(out))
                self.audit.unlink()

    def test_an_event_that_never_arrives_is_refused_with_an_audit_record_that_explain_finds(self):
        # A host that starts the hook and never closes its stdin: the deadline passes before any event was read.
        # The ref the host is given must name a record all the same, since Claude Code is told to look at the log.
        from support import audit_records

        cut_short = json.dumps(self.CLAUDE_CODE_CALL).encode("utf-8")[:-1]
        cases = (("claude-code", b"", ()), ("claude-code", cut_short, ()), ("gemini", b"", ()), ("codex", b"", ()),
                 ("copilot", b"", ("--event", "preToolUse")), ("cursor", b"", ()), ("qwen", b"", ()))
        for host, sent, words in cases:
            with self.subTest(host=host, sent=len(sent)):
                status, out, err = self.run_with_an_open_stdin(self.late_command(host, words=words), sent)
                self.assertEqual(status, 2, out + err)  # no event name is known, so only exit code 2 blocks the call
                ref = self.ref_in(err)
                if out:
                    self.assertEqual(self.ref_in(out), ref)
                record = self.late_record(ref)
                # Nothing of an event that was never read, or not to its end: no tool, no arguments, no session of it.
                self.assertEqual((record["event"], record["tool"], record["server"]), ("call", "?", host))
                self.assertNotIn("args", record)
                self.assertNotEqual(record.get("session"), self.CLAUDE_CODE_CALL["session_id"])
                self.assertNotEqual(record.get("call_id"), self.CLAUDE_CODE_CALL["tool_use_id"])
                self.assertEqual(len(audit_records(self.audit)), 1)
                code, explained, _ = run_cli("explain", self.audit, "--ref", ref)
                self.assertEqual(code, 0, explained)
                self.assertIn("hook_failed", explained)
                self.assertIn(cli_hook.LATE_REASON, explained)
                self.audit.unlink()

    def test_an_event_that_never_arrives_is_refused_without_a_record_when_the_hook_has_no_audit_log(self):
        status, out, err = self.run_with_an_open_stdin(self.late_command("claude-code", audit=False))
        self.assertEqual(status, 2, out + err)
        self.assertIs(json.loads(out)["continue"], False)
        self.ref_in(out)
        self.assertFalse(self.audit.exists())

    # A home folder that cannot be worked out, for a hook that is given no --state-dir (home.home_folder).
    NO_HOME = {"AGENT_SENTINEL_HOME": "not-a-full-path"}

    def without_a_state_folder(self, command):
        at = command.index("--state-dir")
        return command[:at] + command[at + 2:]

    def test_a_hook_whose_options_cannot_be_used_still_refuses_and_records_why(self):
        from support import audit_records

        event = json.dumps(self.CLAUDE_CODE_CALL).encode("utf-8")
        for host, denies in (("claude-code", lambda answer: answer["hookSpecificOutput"]["permissionDecision"]),
                             ("gemini", lambda answer: answer["decision"])):
            with self.subTest(host=host), mock.patch.dict(os.environ, self.NO_HOME):
                code, out, _ = run_cli("hook", host, "--policy", self.policy, "--audit", self.audit, stdin=event)
                self.assertEqual(code, 2)
                self.assertEqual(denies(json.loads(out)), "deny")
                record, = audit_records(self.audit)
                self.assertEqual((record["rule"], record["ref"], record["server"]),
                                 ("hook_failed", self.ref_in(out), host))
                self.assertIn("the hook could not start: AGENT_SENTINEL_HOME must be a full path", record["reason"])
                self.audit.unlink()

    def test_an_event_that_never_arrives_at_a_hook_whose_options_cannot_be_used_is_recorded_with_both_reasons(self):
        for host in ("claude-code", "gemini"):
            with self.subTest(host=host):
                command = self.without_a_state_folder(self.late_command(host))
                status, out, err = self.run_with_an_open_stdin(command, environment=self.NO_HOME)
                self.assertEqual(status, 2, out + err)
                record = self.late_record(self.ref_in(out))
                self.assertEqual(record["server"], host)
                self.assertIn("(the hook could not start: AGENT_SENTINEL_HOME must be a full path", record["reason"])
                self.audit.unlink()

    def test_a_call_checked_in_time_is_answered_as_before_and_leaves_no_watchdog(self):
        import threading

        self.policy = self.write("policy.json", {"default": "allow", "tools": {"Write": "block"}})
        for tool, decision in (("Read", None), ("Write", "deny")):
            with self.subTest(tool=tool):
                event = {**self.CLAUDE_CODE_CALL, "tool_name": tool}
                code, out, _ = run_cli("hook", "claude-code", "--policy", self.policy, "--state-dir",
                                       self.folder / "state", stdin=json.dumps(event).encode("utf-8"))
                self.assertEqual(code, 0)
                if decision is None:
                    self.assertEqual(out, "")
                else:
                    self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], decision)
        for thread in threading.enumerate():
            if thread.name == "agent-sentinel deadline":
                thread.join(5)
                self.assertFalse(thread.is_alive())

    def test_a_call_is_refused_when_its_watchdog_cannot_be_started(self):
        event = json.dumps(self.CLAUDE_CODE_CALL).encode("utf-8")
        with mock.patch.object(cli_hook.Deadline, "__init__", side_effect=RuntimeError("can't start new thread")):
            code, out, _ = run_cli("hook", "claude-code", "--policy", self.policy, "--state-dir", self.folder / "state",
                                   stdin=event)
            self.assertEqual(code, 2)  # as for any failure before the event was read: exit code 2 blocks the call
            self.assertIs(json.loads(out)["continue"], False)
            code, out, _ = run_cli("hook", "gemini", "--policy", self.policy, "--state-dir", self.folder / "state",
                                   stdin=event)
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["decision"], "deny")

    def test_a_watchdog_whose_answer_was_claimed_does_nothing(self):
        refused = []
        deadline = cli_hook.Deadline(lambda event: 0.2, lambda name, ref: refused.append(name), 2)
        deadline.claim()
        for thread in [thread for thread in __import__("threading").enumerate()
                       if thread.name == "agent-sentinel deadline"]:
            thread.join(5)
        self.assertEqual(refused, [])

    def test_every_hosts_deadline_is_below_the_timeout_its_installation_writes(self):
        from agent_sentinel import codex_config, codex_hooks, copilot_config, copilot_hooks, cursor_config, cursor_hooks
        from agent_sentinel import gemini_config, gemini_hooks, hosts, qwen_config, qwen_hooks

        # The refusal needs room after the deadline: its record (at most DEADLINE_RECORD_SECONDS), one step of the
        # check that does not let go of the interpreter, and the start of Python, which the deadline does not count.
        room = cli_hook.DEADLINE_RECORD_SECONDS + 5
        self.assertLessEqual(cli_hook.DEADLINE_SECONDS + room, cli_hook.HOOK_TIMEOUT_SECONDS)
        timeouts = {"codex": codex_config.HOOK_TIMEOUT_SECONDS, "copilot": copilot_config.HOOK_TIMEOUT_SECONDS,
                    "gemini": gemini_config.HOOK_TIMEOUT_MS / 1000, "qwen": qwen_config.HOOK_TIMEOUT_SECONDS}
        for name, timeout in timeouts.items():
            with self.subTest(host=name):
                adapter = hosts.adapter_of(hosts.host(name))
                self.assertIsNone(adapter.event_deadlines)
                self.assertLessEqual(adapter.deadline_seconds + room, timeout)
        self.assertEqual((codex_hooks.DEADLINE_SECONDS, copilot_hooks.DEADLINE_SECONDS, gemini_hooks.DEADLINE_SECONDS,
                          qwen_hooks.DEADLINE_SECONDS), (45, 100, 45, 20))
        # Cursor refuses a hook past its timeout ("failClosed"), so its deadlines only need to come first.
        cursor = cursor_hooks.ADAPTER
        for event in cursor_hooks.EVENTS:
            with self.subTest(host="cursor", event=event):
                timeout = (cursor_config.RESULT_TIMEOUT_SECONDS if event == cursor_hooks.POST_TOOL_USE
                           else cursor_config.HOOK_TIMEOUT_SECONDS)
                self.assertLess(hosts.deadline_of(cursor, event), timeout)
        # An event not read yet has the longest: a result must not be refused for the shorter one of a call.
        self.assertEqual(hosts.deadline_of(cursor, None), cursor_hooks.RESULT_DEADLINE_SECONDS)
