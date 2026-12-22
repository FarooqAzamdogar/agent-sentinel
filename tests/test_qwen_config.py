"""Qwen Code's settings files (qwen_config.py), experimental: `hook install qwen`, `hook uninstall qwen`, `doctor`,
and the qwen template.

Every file is in a temporary home (IsolatedHomeTest); nothing here starts Qwen Code.
"""

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401
from cli_support import IsolatedHomeTest, run_cli

from agent_sentinel import __version__, cli_hook, hosts, qwen_config, qwen_hooks, templates
from agent_sentinel.cli_common import CommandError
from agent_sentinel.policy import Policy
from agent_sentinel.wrapping import PythonCheck

OTHERS_HANDLER = {"type": "command", "command": "node", "args": ["./hooks/check.js"], "timeout": 5}
EVENTS = ["SessionStart", "PreToolUse", "PostToolUse"]


class QwenHomeTest(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        check = mock.patch("agent_sentinel.cli_hook.this_python", return_value=PythonCheck(True, __version__))
        check.start()
        self.addCleanup(check.stop)
        if sys.platform == "win32" and not sys.executable.lower().endswith(".exe"):
            self.skipTest("this Python is no .exe, which Qwen Code's exec form cannot start")
        self.policy = self.write("policy.json", templates.template("qwen"))
        self.qwen = self.user / ".qwen"
        self.qwen.mkdir()
        self.own_file = self.qwen / "settings.json"

    def install(self, *args):
        return run_cli("hook", "install", "qwen", "--policy", self.policy, *args)

    def installed(self, *args):
        code, out, err = self.install("--apply", *args)
        self.assertEqual(code, 0, err)
        return json.loads(self.own_file.read_text(encoding="utf-8"))

    def put(self, path, document):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(document if isinstance(document, str) else json.dumps(document, indent=2), encoding="utf-8")
        return path

    def hooks(self):
        """A settings document with agent-sentinel's hooks, as install writes them."""
        words = [sys.executable, *hosts.hook_words(qwen_config.HOST, True, "/p/policy.json", "/p/a.jsonl", "/p/s")]
        return {"hooks": qwen_config.hook_groups(words)}

    def doctor(self, **more):
        return qwen_config.doctor_lines(**more)

    def levels(self, lines, level):
        return [text for found, text in lines if found == level]

    def said(self, lines, level, words):
        self.assertTrue(any(words in text for text in self.levels(lines, level)),
                        f"no {level} line says {words!r}: {lines}")


class Installing(QwenHomeTest):
    def test_it_shows_the_change_to_the_users_file_and_writes_only_with_apply(self):
        code, out, err = self.install()
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        self.assertIn("never run against Qwen Code", out)
        self.assertIn("needs Qwen Code v0.29.4 or later", out)
        self.assertFalse(self.own_file.exists())
        document = self.installed()
        self.assertEqual(set(document), {"hooks"})
        self.assertEqual(list(document["hooks"]), EVENTS)
        for event, groups in document["hooks"].items():
            self.assertEqual(len(groups), 1)
            (entry,) = groups[0]["hooks"]
            self.assertEqual(qwen_config.entry_problems(event, groups[0], entry), [])

    def test_the_entries_are_exec_form_and_block_on_failure_with_a_timeout_in_seconds(self):
        hooks = self.installed()["hooks"]
        for event in ("PreToolUse", "PostToolUse"):
            group = hooks[event][0]
            self.assertEqual(group["matcher"], "*")
            entry = group["hooks"][0]
            self.assertEqual(set(entry), {"type", "command", "args", "timeout", "onFailure"})
            self.assertEqual((entry["type"], entry["timeout"], entry["onFailure"]), ("command", 30, "block"))
            self.assertLess(entry["timeout"], qwen_config.MILLISECONDS_FROM)
            self.assertLess(entry["timeout"], qwen_config.BATCH_DEADLINE_SECONDS)
        start = hooks["SessionStart"][0]
        self.assertNotIn("matcher", start)
        self.assertNotIn("onFailure", start["hooks"][0])
        self.assertNotIn("name", start["hooks"][0])

    def test_the_entry_runs_this_python_with_full_paths(self):
        entry = self.installed()["hooks"]["PreToolUse"][0]["hooks"][0]
        words = [entry["command"], *entry["args"]]
        self.assertEqual(words[0], os.path.abspath(sys.executable))
        self.assertEqual(words[1:6], ["-I", "-m", "agent_sentinel", "hook", "qwen"])
        self.assertEqual(words[words.index("--policy") + 1], str(self.policy))
        for option in ("--audit", "--state-dir"):
            self.assertTrue(os.path.isabs(words[words.index(option) + 1]))

    def test_installing_twice_changes_nothing_the_second_time(self):
        first = self.installed()
        before = sorted(path.name for path in self.qwen.iterdir())
        code, out, err = self.install("--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing to change", out)
        self.assertEqual(json.loads(self.own_file.read_text(encoding="utf-8")), first)
        self.assertEqual(sorted(path.name for path in self.qwen.iterdir()), before)

    def test_installing_with_other_options_replaces_our_entries_and_keeps_a_backup(self):
        self.installed()
        document = self.installed("--no-log-args")
        for event in EVENTS:
            self.assertEqual(len(document["hooks"][event]), 1)
            self.assertIn("--no-log-args", document["hooks"][event][0]["hooks"][0]["args"])
        self.assertTrue([path for path in self.qwen.iterdir() if path != self.own_file])  # a backup

    def test_another_programs_hooks_and_the_rest_of_the_file_are_kept(self):
        others = {"PreToolUse": [{"matcher": "write_file|edit", "hooks": [OTHERS_HANDLER]}],
                  "Stop": [{"hooks": [OTHERS_HANDLER]}]}
        self.put(self.own_file, {"model": {"name": "qwen3-coder"}, "mcpServers": {"x": {"command": "x"}},
                                 "hooks": others})
        document = self.installed()
        self.assertEqual(document["model"], {"name": "qwen3-coder"})
        self.assertEqual(document["mcpServers"], {"x": {"command": "x"}})
        self.assertEqual(document["hooks"]["Stop"], others["Stop"])
        self.assertEqual(document["hooks"]["PreToolUse"][0], others["PreToolUse"][0])
        self.assertTrue(qwen_config.is_ours(document["hooks"]["PreToolUse"][1]["hooks"][0]))
        self.assertFalse(qwen_config.is_ours(OTHERS_HANDLER))

    def test_an_entry_written_as_one_shell_line_is_ours_too(self):
        words = [sys.executable, *hosts.hook_words(qwen_config.HOST, True, "/p/policy.json", "/p/a.jsonl", "/p/s")]
        line = " ".join(words) if " " not in sys.executable else None
        if line is not None:
            self.assertTrue(qwen_config.is_ours({"type": "command", "command": line}))
        self.assertFalse(qwen_config.is_ours({"type": "command", "command": "echo agent-sentinel hook qwen"}))
        self.assertFalse(qwen_config.is_ours({"type": "command", "command": "python", "args": [1, 2]}))

    def test_a_damaged_file_is_refused_and_left_as_it_is(self):
        for text in ("{", '{"hooks": []}', '{"hooks": {"PreToolUse": {}}}', '{"a": 1, "a": 2}', "[]",
                     '{"hooks": {} // a comment\n}'):
            with self.subTest(text=text):
                self.put(self.own_file, text)
                code, _, err = self.install("--apply")
                self.assertEqual(code, 2)
                self.assertTrue(err)
                self.assertEqual(self.own_file.read_text(encoding="utf-8"), text)

    def test_what_makes_no_sense_for_qwen_code_is_refused_or_said(self):
        code, _, err = self.install("--scan-subagent-reports")
        self.assertEqual(code, 2)
        self.assertIn("Claude Code", err)
        code, out, err = self.install("--scan-all-results")
        self.assertEqual(code, 0, err)
        self.assertIn("every tool's result is scanned always", out)
        self.assertEqual(self.install("--out", self.folder / "x.json")[0], 2)
        self.assertEqual(self.install("--managed", "--out", self.folder / "x.json")[0], 2)
        self.assertFalse((self.folder / "x.json").exists())

    def test_the_system_settings_are_never_written_to(self):
        for place in ("/etc/qwen-code/settings.json", "/etc/qwen-code/system-defaults.json",
                      "/Library/Application Support/QwenCode/settings.json",
                      "C:\\ProgramData\\qwen-code\\settings.json"):
            if os.name != "nt" and place.startswith("C:"):
                continue  # a relative name there, which says nothing of the system's folder
            with self.subTest(place=place):
                code, _, err = self.install("--settings", place, "--apply")
                self.assertEqual(code, 2)
                self.assertIn("does not write to", err)

    def test_a_python_that_is_no_exe_is_refused_on_windows(self):
        for python in ("C:\\tools\\python.cmd", "C:\\tools\\python.bat", "C:\\tools\\python"):
            with self.subTest(python=python), self.assertRaises(CommandError):
                qwen_config.check_python(python, "win32")
        qwen_config.check_python("C:\\Python313\\python.exe", "win32")
        qwen_config.check_python("/usr/bin/python3", "linux")
        with mock.patch.object(sys, "executable", str(self.folder / "python.cmd")), \
                mock.patch.object(qwen_config.sys, "platform", "win32"):
            code, _, err = self.install("--apply")
        self.assertEqual(code, 2)
        self.assertIn(".exe", err)
        self.assertFalse(self.own_file.exists())

    def test_a_policy_that_asks_or_names_sources_or_blocks_the_shell_is_said(self):
        _, out, _ = self.install()
        self.assertNotIn("Warning", out)
        spec = templates.template("claude-code")
        spec["tools"]["x"] = {"action": "allow", "sources": ["user"]}
        self.policy.write_text(json.dumps(spec), encoding="utf-8")
        _, out, _ = self.install()
        self.assertIn("blocks Qwen Code's own tool run_shell_command", out)
        self.assertIn("such a call is refused", out)
        self.assertIn("\"sources\"", out)
        self.assertIn("may be a name Qwen Code shortened", out)  # claude-code has mcp__*

    def test_without_the_qwen_folder_nothing_is_made_and_the_error_says_what_to_do(self):
        self.qwen.rmdir()
        code, _, err = self.install("--apply")
        self.assertEqual(code, 2)
        self.assertIn("--settings", err)
        self.assertFalse(self.qwen.exists())

    def test_a_projects_file_is_warned_about_and_more_so_with_the_policy_inside(self):
        folder = self.project / ".qwen"
        folder.mkdir()
        code, out, err = self.install("--settings", folder / "settings.json", "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("a project's settings file", out)
        self.assertIn("approve", out)
        self.assertNotIn("inside the project folder", out)
        inside = self.project / "policy.json"
        inside.write_text(json.dumps(templates.template("qwen")), encoding="utf-8")
        _, out, _ = run_cli("hook", "install", "qwen", "--policy", inside, "--settings", folder / "settings.json")
        self.assertIn("the policy would be inside the project folder", out)


class Uninstalling(QwenHomeTest):
    def test_only_our_entries_go_and_the_rest_stays(self):
        theirs = {"model": {"name": "x"}, "hooks": {"PreToolUse": [{"matcher": "x", "hooks": [OTHERS_HANDLER]}]}}
        self.put(self.own_file, theirs)
        self.installed()
        code, out, err = run_cli("hook", "uninstall", "qwen", "--settings", self.own_file)
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        code, out, err = run_cli("hook", "uninstall", "qwen", "--settings", self.own_file, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(self.own_file.read_text(encoding="utf-8")), theirs)
        _, out, _ = run_cli("hook", "uninstall", "qwen", "--settings", self.own_file, "--apply")
        self.assertIn("Nothing to change", out)

    def test_a_missing_or_damaged_file_is_an_error(self):
        code, _, err = run_cli("hook", "uninstall", "qwen", "--settings", self.own_file, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("no file", err)
        self.put(self.own_file, "{")
        self.assertEqual(run_cli("hook", "uninstall", "qwen", "--settings", self.own_file, "--apply")[0], 2)
        self.assertEqual(self.own_file.read_text(encoding="utf-8"), "{")


class WhatDoctorSays(QwenHomeTest):
    def test_nothing_where_qwen_code_has_not_been_used(self):
        self.qwen.rmdir()
        self.assertEqual(self.doctor(), [])
        (self.project / ".qwen").mkdir()
        self.assertNotEqual(self.doctor(), [])

    def test_qwen_code_without_our_hooks_is_told_how_to_install_them(self):
        lines = self.doctor()
        self.assertEqual([level for level, _ in lines], ["info"])
        self.assertIn("hook install qwen", lines[0][1])

    def test_installed_hooks_are_reported_with_the_version_they_need(self):
        self.installed()
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.said(lines, "info", "your own file")
        self.said(lines, "info", ", ".join(EVENTS))
        self.said(lines, "warn", "needs Qwen Code v0.29.4 or later")
        self.said(lines, "info", "never run against Qwen Code")

    def test_an_entry_that_fails_open_or_leaves_tools_out_is_said(self):
        document = self.hooks()
        del document["hooks"]["PostToolUse"]
        del document["hooks"]["SessionStart"]
        entry = document["hooks"]["PreToolUse"][0]["hooks"][0]
        del entry["onFailure"]
        self.put(self.own_file, document)
        lines = self.doctor()
        self.said(lines, "fail", "has no \"onFailure\": \"block\"")
        self.said(lines, "fail", "no entry of agent-sentinel's that runs as installed is under PreToolUse")
        self.said(lines, "warn", "under PostToolUse: what tools return is not scanned")
        self.said(lines, "warn", "under SessionStart")
        document = self.hooks()
        group = document["hooks"]["PreToolUse"][0]
        group["matcher"] = "write_file"
        group["hooks"][0].update(name="agent-sentinel", timeout=90_000, **{"async": True})
        self.put(self.own_file, document)
        lines = self.doctor()
        self.said(lines, "fail", "its matcher is write_file")
        self.said(lines, "warn", "it has a \"name\"")
        self.said(lines, "fail", "\"async\"")
        self.said(lines, "info", "its \"timeout\" is 90 s")

    def test_a_shell_line_or_a_program_by_name_is_said(self):
        document = self.hooks()
        entry = document["hooks"]["PreToolUse"][0]["hooks"][0]
        entry["command"] = "python"
        self.put(self.own_file, document)
        self.said(self.doctor(), "warn", "by name and not by its full path")
        words = [entry["command"], *entry.pop("args")]
        entry["command"] = " ".join(words)
        self.put(self.own_file, document)
        self.said(self.doctor(), "warn", "it has no \"args\"")
        problems = qwen_config._words_problems(["C:\\Python\\python", "-I", "-m", "agent_sentinel", "hook",
                                                "qwen"], "win32")
        self.assertTrue(any("no .exe" in problem for problem in problems))

    def test_disable_all_hooks_in_the_users_or_the_projects_file_is_a_failure(self):
        self.put(self.own_file, {**self.hooks(), "disableAllHooks": True})
        self.said(self.doctor(), "fail", "\"disableAllHooks\": true")
        self.put(self.own_file, {**self.hooks(), "disableAllHooks": False})
        self.assertEqual(self.levels(self.doctor(), "fail"), [])
        self.put(self.project / ".qwen" / "settings.json", {"disableAllHooks": True})
        self.said(self.doctor(), "fail", "a project's value outranks the user's")
        self.put(self.project / ".qwen" / "settings.json", {"disableAllHooks": "yes"})
        self.said(self.doctor(), "fail", "a value that is no true or false")

    def test_the_variables_that_switch_hooks_off_are_said(self):
        self.installed()
        lines = self.doctor(environ={**os.environ, "QWEN_CODE_SAFE_MODE": "1"})
        self.said(lines, "warn", "QWEN_CODE_SAFE_MODE is set here")

    def test_a_project_only_install_is_flagged(self):
        self.put(self.project / ".qwen" / "settings.json", self.hooks())
        lines = self.doctor()
        self.said(lines, "info", "this project's file")
        self.said(lines, "warn", "only in this project's .qwen/settings.json")
        self.installed()
        self.assertFalse(any("only in this project" in text for _, text in self.doctor()))

    def test_a_file_that_cannot_be_read_is_cannot_tell(self):
        self.put(self.own_file, "{")
        lines = self.doctor()
        self.said(lines, "warn", "cannot be read with certainty")
        self.said(lines, "warn", "no agent-sentinel hook was found")

    def test_a_file_with_many_entries_is_read_only_so_far_and_quickly(self):
        from agent_sentinel.control_plane import MAX_HOOK_ENTRIES

        handler = {**OTHERS_HANDLER, "args": ["x"] * 50}
        groups = [{"matcher": "*", "hooks": [handler] * 10} for _ in range(MAX_HOOK_ENTRIES)]
        self.put(self.own_file, json.dumps({"hooks": {"PreToolUse": groups}}))
        started = time.perf_counter()
        self.said(self.doctor(), "warn", "more hook entries than doctor reads")
        self.assertLess(time.perf_counter() - started, support.time_limit(20))

    def test_the_doctor_command_shows_the_section_and_fails_when_hooks_are_off(self):
        self.installed()
        code, out, err = run_cli("doctor")
        self.assertIn("Qwen Code hooks", out)
        report = json.loads(run_cli("doctor", "--format", "json")[1])
        self.assertEqual([line for line in report["qwen"] if line["level"] == "fail"], [])
        for key in ("codex", "copilot", "cursor", "gemini"):
            self.assertIn(key, report)  # every key a script reads is still there
        document = json.loads(self.own_file.read_text(encoding="utf-8"))
        document["disableAllHooks"] = True
        self.put(self.own_file, document)
        code, out, err = run_cli("doctor")
        self.assertEqual(code, 1, err)
        sarif = json.loads(run_cli("doctor", "--format", "sarif")[1])
        rules = {result["ruleId"] for run in sarif["runs"] for result in run["results"]}
        self.assertIn("doctor.qwen-hooks-off", rules)
        self.assertIn("doctor.qwen-hooks", rules)  # the line on the version it needs, a warning

    def test_doctor_says_nothing_of_qwen_code_on_a_machine_without_it(self):
        self.qwen.rmdir()
        _, out, _ = run_cli("doctor")
        self.assertNotIn("Qwen Code hooks", out)
        self.assertEqual(json.loads(run_cli("doctor", "--format", "json")[1])["qwen"], [])

    def test_the_installation_names_its_files_for_the_help_texts(self):
        files = qwen_config.INSTALLATION.files()
        self.assertEqual(files[0], str(self.own_file))
        self.assertEqual(files[1], ".qwen/settings.json")
        self.assertIs(hosts.installation_of(hosts.host("qwen")), qwen_config.INSTALLATION)
        self.assertIn("qwen", cli_hook.OTHER_HOSTS)


class TheQwenTemplate(unittest.TestCase):
    def setUp(self):
        self.spec = templates.template("qwen")
        self.policy = Policy.from_dict(self.spec)

    def test_it_loads_without_a_warning_asks_about_nothing_and_has_no_rule_for_an_mcp_tool(self):
        self.assertEqual(self.policy.warnings(), [])
        self.assertFalse(self.policy.may_ask())
        self.assertEqual(self.spec["default"], "block")
        self.assertFalse([name for name in self.spec["tools"] if "*" in name or name.startswith("mcp__")])

    def test_every_tool_qwen_code_lists_has_a_rule_or_is_left_without_one_and_the_table_is_dated(self):
        for tool in templates.QWEN_DOCUMENTED_TOOLS:
            self.assertNotEqual(tool in self.spec["tools"], tool in templates.QWEN_TOOLS_WITHOUT_A_RULE, tool)
        for tool in self.spec["tools"]:
            self.assertIn(tool, templates.QWEN_DOCUMENTED_TOOLS)
        self.assertRegex(templates.QWEN_TOOL_TABLE_DATE, r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(len(set(templates.QWEN_DOCUMENTED_TOOLS)), len(templates.QWEN_DOCUMENTED_TOOLS))
        for tool in ("exec", "tool_call", "save_memory", "manage_memory", "monitor", "cron_create"):
            self.assertIn(tool, templates.QWEN_TOOLS_WITHOUT_A_RULE)

    def test_every_argument_of_a_tool_it_reads_is_read_by_a_rule_or_listed_as_harmless(self):
        read_by_the_adapter = {"run_shell_command": {"command", qwen_hooks.FOLDER_KEY}}
        unchecked = {}
        for tool, arguments in templates.QWEN_TOOL_ARGUMENTS.items():
            self.assertIn(tool, templates.QWEN_DOCUMENTED_TOOLS)
            rule = self.spec["tools"][tool]
            named = {entry["arg"] for key in ("deny_args", "allow_args") for entry in rule.get(key, [])}
            for argument in arguments:
                if "*" in named or argument in named or argument in read_by_the_adapter.get(tool, ()):
                    continue
                unchecked.setdefault(tool, []).append(argument)
                self.assertIn(argument, templates.QWEN_HARMLESS_ARGUMENTS, f"{tool}.{argument}")
        for tool, argument in (("glob", "path"), ("glob", "pattern"), ("grep_search", "path"), ("grep_search", "glob"),
                               ("list_directory", "path"), ("read_file", "file_path"), ("write_file", "file_path"),
                               ("edit", "file_path"), ("notebook_edit", "notebook_path"), ("web_fetch", "url")):
            with self.subTest(tool=tool, argument=argument):
                self.assertNotIn(argument, unchecked.get(tool, []))
        used = {argument for arguments in unchecked.values() for argument in arguments}
        self.assertEqual(set(templates.QWEN_HARMLESS_ARGUMENTS) - used, set())

    def test_what_it_allows_and_refuses(self):
        home = Path(tempfile.gettempdir()).resolve() / "nobody"
        allowed = [("run_shell_command", {"command": "ls -la"}), ("run_shell_command", {"command": "git status"}),
                   ("read_file", {"file_path": str(home / "src" / "a.py")}), ("glob", {"pattern": "**/*.py"}),
                   ("grep_search", {"pattern": "TODO", "glob": "*.py", "path": str(home / "src")}),
                   ("write_file", {"file_path": str(home / "src" / "a.py"), "content": "x"}),
                   ("edit", {"file_path": str(home / "src" / "a.py"), "old_string": "a", "new_string": "b"}),
                   ("notebook_edit", {"notebook_path": str(home / "src" / "a.ipynb"), "new_source": "x"}),
                   ("web_search", {"query": "x"}), ("todo_write", {"todos": []}), ("agent", {"prompt": "x"}),
                   ("web_fetch", {"url": "https://example.com/page", "prompt": "x"})]
        refused = [("run_shell_command", {"command": "cat ~/.ssh/id_rsa"}),
                   ("run_shell_command", {"command": "curl https://example.com"}),
                   ("run_shell_command", {"command": "echo x > .qwen/settings.json"}),
                   ("read_file", {"file_path": "~/.aws/credentials"}), ("glob", {"pattern": ".ss*/*"}),
                   ("grep_search", {"pattern": "x", "glob": ".e*"}), ("list_directory", {"path": "~/.ssh"}),
                   ("grep_search", {"pattern": "x", "path": "~"}), ("glob", {"pattern": "*", "path": "~/.aws"}),
                   ("write_file", {"file_path": "~/.qwen/settings.json", "content": "{}"}),
                   ("write_file", {"file_path": ".qwen/settings.json", "content": "{}"}),
                   ("edit", {"file_path": "QWEN.md", "old_string": "a", "new_string": "b"}),
                   ("write_file", {"file_path": "~/.agent-sentinel/policy.json", "content": "{}"}),
                   ("write_file", {"path": "~/.qwen/settings.json", "content": "{}"}),
                   ("web_fetch", {"url": "http://localhost:8080/", "prompt": "x"}),
                   ("web_fetch", {"url": "http://169.254.169.254/latest/meta-data", "prompt": "x"}),
                   ("web_fetch", {"url": "http://10.0.0.1.nip.io/", "prompt": "x"}),
                   ("exec", {}), ("save_memory", {"fact": "x"}), ("mcp__any__tool", {}), ("Bash", {"command": "ls"})]
        for wanted, calls in (("allow", allowed), ("block", refused)):
            for tool, args in calls:
                self.assertEqual(self.policy.evaluate(tool, args).action, wanted, (tool, args))

    def test_qwen_codes_own_sign_in_is_out_of_reach_by_its_file_and_by_its_folder(self):
        """~/.qwen/oauth_creds.json was readable, and a search or a listing given ~/.qwen (or ~/.gemini) reached
        the token files that a read of the file itself was refused for."""
        for home in ("~", "/home/me", "C:\\Users\\me"):
            sep = "\\" if home.startswith("C:") else "/"
            for folder in (".qwen", ".gemini"):
                path = home + sep + folder
                refused = [("read_file", {"file_path": path + sep + "oauth_creds.json"}),
                           ("read_file", {"file_path": path + sep + "mcp-oauth-tokens.json"}),
                           ("grep_search", {"pattern": "refresh_token", "path": path}),
                           ("grep_search", {"pattern": "refresh_token", "path": path + sep}),
                           ("grep_search", {"pattern": "token", "glob": folder + "/*.json"}),
                           ("glob", {"pattern": "*.json", "path": path}), ("glob", {"pattern": path + sep + "o*"}),
                           ("list_directory", {"path": path})]
                for tool, args in refused:
                    with self.subTest(tool=tool, args=args):
                        self.assertEqual(self.policy.evaluate(tool, args).action, "block")
        self.assertEqual(self.policy.evaluate("run_shell_command", {"command": "cat ~/.qwen/oauth_creds.json"}).action,
                         "block")
        project = Path(tempfile.gettempdir()).resolve() / "nobody" / "proj"
        allowed = [("read_file", {"file_path": "/home/me/.qwen/oauth_creds.json.example"}),
                   ("read_file", {"file_path": "/home/me/.qwen/QWEN.md"}),
                   ("grep_search", {"pattern": "TODO", "path": "/home/me/.qwen/skills"}),
                   ("glob", {"pattern": "*.md", "path": "/home/me/.qwen/commands"}),
                   ("list_directory", {"path": "/home/me/.qwen/tmp/3f2a"}),
                   ("grep_search", {"pattern": "\\.qwen/", "path": str(project)}),
                   ("glob", {"pattern": "docs/qwen/*.md", "path": str(project)}),
                   ("list_directory", {"path": str(project / "qwen")}),
                   ("grep_search", {"pattern": "x", "path": str(project), "glob": "*.qwenignore"})]
        for tool, args in allowed:
            with self.subTest(tool=tool, args=args):
                self.assertEqual(self.policy.evaluate(tool, args).action, "allow")
        for tool in ("list_directory", "glob", "grep_search"):
            entries = [entry for entry in self.spec["tools"][tool]["deny_args"]
                       if entry.get("pattern") != templates.ROUNDABOUT_SECRET_PATH_PATTERN]
            self.assertEqual(entries[0]["type"], "path")
            self.assertEqual(entries[-1]["pattern"], templates.SIGN_IN_FOLDER_PATTERN)
            # The entries for a roundabout path through a credential folder came after them (0.14).
            self.assertEqual(self.spec["tools"][tool]["deny_args"][-1]["pattern"],
                             templates.ROUNDABOUT_SECRET_PATH_PATTERN)

    def test_the_sign_in_folder_spelled_in_a_roundabout_way_is_refused_too(self):
        """0.13.0 refused ~/.qwen given to a search or a listing, but not ~/.qwen/tmp/.., which every system opens
        as the same folder, nor a file pattern below ~/.qwen/./ or ~/.qwen/tmp/../."""
        for home in ("~", "/home/me", "C:\\Users\\me"):
            sep = "\\" if home.startswith("C:") else "/"
            for folder in (".qwen", ".gemini"):
                path = home + sep + folder
                for spelling in (path + sep + "tmp" + sep + "..", path + sep + "skills" + sep + ".." + sep,
                                 path + sep + "tmp" + sep + ".." + sep + "*.json", path + sep + "." + sep + "o*",
                                 path + sep + sep + "oauth_creds.json", path + sep + "." + sep + "oauth_creds.json"):
                    for tool, args in (("grep_search", {"pattern": "token", "path": spelling}),
                                       ("grep_search", {"pattern": "token", "glob": spelling}),
                                       ("glob", {"pattern": spelling}), ("glob", {"pattern": "*", "path": spelling}),
                                       ("list_directory", {"path": spelling}), ("read_file", {"file_path": spelling})):
                        with self.subTest(tool=tool, args=args):
                            self.assertEqual(self.policy.evaluate(tool, args).action, "block")
        for tool, args in (("list_directory", {"path": "/home/me/.qwen/tmp/3f2a"}),
                           ("grep_search", {"pattern": "x", "path": "src/../lib"}),
                           ("glob", {"pattern": "src/../docs/*.md"})):
            with self.subTest(tool=tool, args=args):
                self.assertEqual(self.policy.evaluate(tool, args).action, "allow")

    def test_init_writes_it(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "policy.json"
            code, out, err = run_cli("init", "--template", "qwen", "--out", target)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), self.spec)
            self.assertIn("hook install qwen", out)
