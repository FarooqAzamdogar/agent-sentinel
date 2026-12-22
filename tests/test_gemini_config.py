"""Gemini CLI's settings files (gemini_config.py), experimental: what `hook install gemini` writes, `hook
uninstall` takes out and `doctor` reads; the gemini template.

Every file is in a temporary home: nothing of a real Gemini CLI is read, and nothing starts one.
"""

import json
import os
import re
import shlex
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401
from cli_support import IsolatedHomeTest, run_cli

from agent_sentinel import __version__, cli_hook, gemini_config, gemini_hooks, hosts, templates
from agent_sentinel.policy import Policy
from agent_sentinel.wrapping import PythonCheck

# A user folder with a space and an apostrophe, which the PowerShell line must hand on whole.
WINDOWS_WORDS = ["C:\\Program Files\\Python 3.13\\python.exe", "-I", "-m", "agent_sentinel", "hook", "gemini",
                 "--policy", "C:\\Users\\Ann O'Neil\\.agent-sentinel\\policy.json"]
POSIX_WORDS = ["/opt/my python/bin/python3", "-I", "-m", "agent_sentinel", "hook", "gemini",
               "--policy", "/home/ann o'neil/.agent-sentinel/policy.json"]
OTHERS_HANDLER = {"name": "security-check", "type": "command", "command": "$GEMINI_PROJECT_DIR/.gemini/hooks/s.sh",
                  "timeout": 5000}
EVENTS = ["SessionStart", "BeforeTool", "AfterTool"]


class GeminiHomeTest(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        check = mock.patch("agent_sentinel.cli_hook.this_python", return_value=PythonCheck(True, __version__))
        check.start()
        self.addCleanup(check.stop)
        self.policy = self.write("policy.json", templates.template("gemini"))
        self.gemini = self.user / ".gemini"
        self.gemini.mkdir()
        self.own_file = self.gemini / "settings.json"

    def install(self, *args):
        return run_cli("hook", "install", "gemini", "--policy", self.policy, *args)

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
        words = [sys.executable, *hosts.hook_words(gemini_config.HOST, True, "/p/policy.json", "/p/a.jsonl", "/p/s")]
        return {"hooks": gemini_config.hook_groups(words)}

    def doctor(self, **more):
        return gemini_config.doctor_lines(**more)

    def levels(self, lines, level):
        return [text for found, text in lines if found == level]

    def said(self, lines, level, words):
        self.assertTrue(any(words in text for text in self.levels(lines, level)),
                        f"no {level} line says {words!r}: {lines}")


class TheCommandLineOfAHook(unittest.TestCase):
    def test_the_windows_line_calls_the_program_and_leaves_the_exit_code_to_gemini_cli(self):
        line = gemini_config.command_line(WINDOWS_WORDS, "win32")
        self.assertEqual(
            line,
            "& 'C:\\Program Files\\Python 3.13\\python.exe' '-I' '-m' 'agent_sentinel' 'hook' 'gemini' '--policy' "
            "'C:\\Users\\Ann O''Neil\\.agent-sentinel\\policy.json'")
        for later in ("&&", "||", "??", '"', "`", "LASTEXITCODE"):
            self.assertNotIn(later, line)
        self.assertEqual(gemini_config.line_words(line, "win32"), WINDOWS_WORDS)

    def test_the_posix_line_is_quoted_for_bash(self):
        line = gemini_config.command_line(POSIX_WORDS, "linux")
        self.assertEqual(shlex.split(line), POSIX_WORDS)
        self.assertEqual(gemini_config.line_words(line, "linux"), POSIX_WORDS)

    def test_a_line_that_is_more_than_what_install_writes_reads_as_nothing(self):
        line = gemini_config.command_line(WINDOWS_WORDS, "win32")
        too_long = "x" * (gemini_config.MAX_COMMAND_CHARS + 1)
        for other in (line + "; rm x", "& 'x'; " + line, line + "; exit 0", too_long):
            with self.subTest(other=other[:60]):
                self.assertIsNone(gemini_config.line_words(other, "win32"))
        posix = gemini_config.command_line(POSIX_WORDS, "linux")
        for other in (posix + " ; rm x", posix + " | tee x", "cd /; " + posix, posix + " || true"):
            self.assertIsNone(gemini_config.line_words(other, "linux"))

    def test_the_groups_cover_every_tool_and_each_handler_is_named_and_timed(self):
        groups = gemini_config.hook_groups(POSIX_WORDS, "linux")
        self.assertEqual(list(groups), EVENTS)
        self.assertEqual(groups["SessionStart"], [{"hooks": [gemini_config.handler(POSIX_WORDS, "linux")]}])
        for event in ("BeforeTool", "AfterTool"):
            (group,) = groups[event]
            self.assertEqual(group["matcher"], ".*")
            (entry,) = group["hooks"]
            self.assertEqual(entry, {"name": "agent-sentinel", "type": "command",
                                     "command": gemini_config.command_line(POSIX_WORDS, "linux"), "timeout": 60000})

    def test_a_handler_is_ours_only_when_it_runs_agent_sentinel_for_gemini(self):
        for platform in ("win32", "linux"):
            self.assertTrue(gemini_config.is_ours(gemini_config.handler(WINDOWS_WORDS, platform)), platform)
        for other in (OTHERS_HANDLER, {"command": 5}, "x", None,
                      {"command": gemini_config.command_line([*WINDOWS_WORDS[:5], "cursor"], "linux")}):
            self.assertFalse(gemini_config.is_ours(other), other)

    def test_what_differs_from_what_install_writes_is_named(self):
        words = [sys.executable, *hosts.hook_words(gemini_config.HOST, True, "/p/policy.json", "/p/a", "/p/s")]
        group = {"matcher": ".*", "hooks": [gemini_config.handler(words)]}
        self.assertEqual(gemini_config.entry_problems("BeforeTool", group, group["hooks"][0]), [])
        cases = (({"timeout": None}, {}, "info", "default of 60000"), ({"timeout": 5000}, {}, "warn", "lets the call"),
                 ({"timeout": "60000"}, {}, "warn", "no number"), ({"type": "prompt"}, {}, "fail", "type"),
                 ({"name": "x"}, {}, "info", "\"name\""), ({}, {"matcher": "run_shell_command"}, "fail", "matcher"),
                 ({"command": gemini_config.command_line([*words, "--extra"])}, {}, "warn", "does not write"))
        for change, group_change, level, text in cases:
            with self.subTest(change=change, group=group_change):
                entry = {**group["hooks"][0], **change}
                entry = {key: value for key, value in entry.items() if value is not None}
                problems = gemini_config.entry_problems("BeforeTool", {**group, **group_change}, entry)
                self.assertTrue(any(found == level and text in said for found, said in problems), problems)
        self.assertEqual(gemini_config.entry_problems("BeforeModel", group, group["hooks"][0])[0][0], "warn")

    def test_the_system_locations_are_told_by_their_text_on_every_system(self):
        for place in ("/etc/gemini-cli/settings.json", "C:\\ProgramData\\gemini-cli\\settings.json",
                      "/Library/Application Support/GeminiCli/settings.json", "c:/programdata/Gemini-CLI/x"):
            self.assertTrue(gemini_config.is_system_location(place), place)
        for other in ("/home/me/.gemini/settings.json", "/etc/gemini-cli.bak/x", "docs/gemini-cli/settings.json"):
            self.assertFalse(gemini_config.is_system_location(other), other)


class Installing(GeminiHomeTest):
    def test_it_shows_the_change_to_the_users_file_and_writes_only_with_apply(self):
        code, out, err = self.install()
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        self.assertIn("settings.json", out)
        self.assertIn("EXPERIMENTAL", out)
        self.assertIn("never run against Gemini CLI", out)
        self.assertIn("past its timeout", out)
        self.assertFalse(self.own_file.exists())
        document = self.installed()
        self.assertEqual(set(document), {"hooks"})
        self.assertEqual(list(document["hooks"]), EVENTS)
        for event, groups in document["hooks"].items():
            self.assertEqual(len(groups), 1)
            (entry,) = groups[0]["hooks"]
            self.assertEqual(gemini_config.entry_problems(event, groups[0], entry), [])

    def test_the_entry_runs_this_python_with_full_paths(self):
        entry = self.installed()["hooks"]["BeforeTool"][0]["hooks"][0]
        words = gemini_config.line_words(entry["command"])
        self.assertEqual(words[0], os.path.abspath(sys.executable))
        self.assertEqual(words[1:6], ["-I", "-m", "agent_sentinel", "hook", "gemini"])
        self.assertEqual(words[words.index("--policy") + 1], str(self.policy))
        for option in ("--audit", "--state-dir"):
            self.assertTrue(os.path.isabs(words[words.index(option) + 1]))

    def test_installing_twice_changes_nothing_the_second_time(self):
        first = self.installed()
        before = sorted(path.name for path in self.gemini.iterdir())
        code, out, err = self.install("--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing to change", out)
        self.assertEqual(json.loads(self.own_file.read_text(encoding="utf-8")), first)
        self.assertEqual(sorted(path.name for path in self.gemini.iterdir()), before)

    def test_installing_with_other_options_replaces_our_entries_and_keeps_a_backup(self):
        self.installed()
        document = self.installed("--no-log-args")
        for event in EVENTS:
            self.assertEqual(len(document["hooks"][event]), 1)
            self.assertIn("--no-log-args", document["hooks"][event][0]["hooks"][0]["command"])
        self.assertTrue([path for path in self.gemini.iterdir() if path != self.own_file])  # a backup

    def test_another_programs_hooks_and_the_rest_of_the_file_are_kept(self):
        others = {"BeforeTool": [{"matcher": "write_file|replace", "hooks": [OTHERS_HANDLER]}],
                  "AfterAgent": [{"hooks": [OTHERS_HANDLER]}]}
        self.put(self.own_file, {"general": {"vimMode": True}, "mcpServers": {"x": {"command": "x"}}, "hooks": others})
        document = self.installed()
        self.assertEqual(document["general"], {"vimMode": True})
        self.assertEqual(document["mcpServers"], {"x": {"command": "x"}})
        self.assertEqual(document["hooks"]["AfterAgent"], others["AfterAgent"])
        self.assertEqual(document["hooks"]["BeforeTool"][0], others["BeforeTool"][0])
        self.assertTrue(gemini_config.is_ours(document["hooks"]["BeforeTool"][1]["hooks"][0]))

    def test_a_damaged_file_is_refused_and_left_as_it_is(self):
        for text in ("{", '{"hooks": []}', '{"hooks": {"BeforeTool": {}}}', '{"a": 1, "a": 2}', "[]",
                     '{"hooks": {} // a comment\n}'):
            with self.subTest(text=text):
                self.put(self.own_file, text)
                code, _, err = self.install("--apply")
                self.assertEqual(code, 2)
                self.assertTrue(err)
                self.assertEqual(self.own_file.read_text(encoding="utf-8"), text)

    def test_what_makes_no_sense_for_gemini_cli_is_refused_or_said(self):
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
        for place in ("/etc/gemini-cli/settings.json", "/Library/Application Support/GeminiCli/settings.json",
                      "C:\\ProgramData\\gemini-cli\\settings.json"):
            if os.name != "nt" and place.startswith("C:"):
                continue  # a relative name there, which says nothing of the system's folder
            with self.subTest(place=place):
                code, _, err = self.install("--settings", place, "--apply")
                self.assertEqual(code, 2)
                self.assertIn("does not write to", err)

    def test_a_policy_that_asks_or_names_sources_or_blocks_the_shell_is_said(self):
        _, out, _ = self.install()
        self.assertNotIn("Warning", out)
        spec = templates.template("claude-code")
        spec["tools"]["x"] = {"action": "allow", "sources": ["user"]}
        self.policy.write_text(json.dumps(spec), encoding="utf-8")
        _, out, _ = self.install()
        self.assertIn("blocks Gemini CLI's own tool run_shell_command", out)
        self.assertIn("such a call is refused", out)
        self.assertIn("\"sources\"", out)

    def test_without_the_gemini_folder_nothing_is_made_and_the_error_says_what_to_do(self):
        self.gemini.rmdir()
        code, _, err = self.install("--apply")
        self.assertEqual(code, 2)
        self.assertIn("--settings", err)
        self.assertFalse(self.gemini.exists())

    def test_a_projects_file_is_warned_about_and_more_so_with_the_policy_inside(self):
        folder = self.project / ".gemini"
        folder.mkdir()
        code, out, err = self.install("--settings", folder / "settings.json", "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("a project's settings file", out)
        self.assertNotIn("inside the project folder", out)
        self.assertTrue((folder / "settings.json").is_file())
        inside = self.project / "policy.json"
        inside.write_text(json.dumps(templates.template("gemini")), encoding="utf-8")
        _, out, _ = run_cli("hook", "install", "gemini", "--policy", inside, "--settings", folder / "settings.json")
        self.assertIn("the policy would be inside the project folder", out)
        _, out, _ = self.install()
        self.assertNotIn("a project's settings file", out)  # the user's own file


class Uninstalling(GeminiHomeTest):
    def test_only_our_entries_go_and_the_rest_stays(self):
        theirs = {"general": {"vimMode": True}, "hooks": {"BeforeTool": [{"matcher": "x", "hooks": [OTHERS_HANDLER]}]}}
        self.put(self.own_file, theirs)
        self.installed()
        code, out, err = run_cli("hook", "uninstall", "gemini", "--settings", self.own_file)
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        code, out, err = run_cli("hook", "uninstall", "gemini", "--settings", self.own_file, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(self.own_file.read_text(encoding="utf-8")), theirs)
        _, out, _ = run_cli("hook", "uninstall", "gemini", "--settings", self.own_file, "--apply")
        self.assertIn("Nothing to change", out)

    def test_a_missing_or_damaged_file_is_an_error(self):
        code, _, err = run_cli("hook", "uninstall", "gemini", "--settings", self.own_file, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("no file", err)
        self.put(self.own_file, "{")
        self.assertEqual(run_cli("hook", "uninstall", "gemini", "--settings", self.own_file, "--apply")[0], 2)
        self.assertEqual(self.own_file.read_text(encoding="utf-8"), "{")


class WhatDoctorSays(GeminiHomeTest):
    def test_nothing_where_gemini_cli_has_not_been_used(self):
        self.gemini.rmdir()
        self.assertEqual(self.doctor(), [])
        (self.project / ".gemini").mkdir()
        self.assertNotEqual(self.doctor(), [])

    def test_gemini_cli_without_our_hooks_is_told_how_to_install_them(self):
        lines = self.doctor()
        self.assertEqual([level for level, _ in lines], ["info"])
        self.assertIn("hook install gemini", lines[0][1])

    def test_installed_hooks_are_reported_with_the_lines_of_their_own(self):
        self.installed()
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.said(lines, "info", "your own file")
        self.said(lines, "info", ", ".join(EVENTS))
        self.said(lines, "warn", "past its timeout or cannot be started lets the call run on Gemini CLI")
        self.said(lines, "info", "never run against Gemini CLI")

    def test_an_event_left_out_or_a_matcher_that_leaves_tools_out_is_said(self):
        document = self.hooks()
        del document["hooks"]["AfterTool"]
        del document["hooks"]["SessionStart"]
        document["hooks"]["BeforeTool"][0]["matcher"] = "write_file"
        self.put(self.own_file, document)
        lines = self.doctor()
        self.said(lines, "fail", "its matcher is write_file")
        self.said(lines, "fail", "no entry of agent-sentinel's that runs as installed is under BeforeTool")
        self.said(lines, "warn", "under AfterTool: what tools return is not scanned")
        self.said(lines, "warn", "under SessionStart")

    def test_the_switches_that_turn_hooks_off_are_failures(self):
        for config, words in (({"enabled": False}, "switches every hook off"),
                              ({"enabled": "no"}, "switches every hook off"),
                              ({"disabled": ["agent-sentinel"]}, "switches it off"), ([], "not an object"),
                              ({"disabled": "agent-sentinel"}, "not a list of names")):
            with self.subTest(config=config):
                self.put(self.own_file, {**self.hooks(), "hooksConfig": config})
                self.said(self.doctor(), "fail", words)
        self.put(self.own_file, {**self.hooks(), "hooksConfig": {"enabled": True, "disabled": ["other"]}})
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.said(lines, "info", "none of them agent-sentinel's")
        self.put(self.project / ".gemini" / "settings.json", {"hooksConfig": {"enabled": False}})
        self.said(self.doctor(), "fail", "a project's settings override the user's")

    def test_a_project_only_install_is_flagged(self):
        self.put(self.project / ".gemini" / "settings.json", self.hooks())
        lines = self.doctor()
        self.said(lines, "info", "this project's file")
        self.said(lines, "warn", "only in this project's .gemini/settings.json")
        self.installed()
        self.assertFalse(any("only in this project" in text for _, text in self.doctor()))

    def test_a_file_that_cannot_be_read_is_cannot_tell(self):
        self.put(self.own_file, "{")
        lines = self.doctor()
        self.said(lines, "warn", "cannot be read with certainty")
        self.said(lines, "warn", "no agent-sentinel hook was found")  # not "info": a file was not read

    def test_a_file_with_many_entries_is_read_only_so_far_and_quickly(self):
        from agent_sentinel.control_plane import MAX_HOOK_ENTRIES

        handler = {**OTHERS_HANDLER, "command": "x " * 50}
        groups = [{"matcher": ".*", "hooks": [handler] * 10} for _ in range(MAX_HOOK_ENTRIES)]
        self.put(self.own_file, json.dumps({"hooks": {"BeforeTool": groups}}))
        started = time.perf_counter()
        self.said(self.doctor(), "warn", "more hook entries than doctor reads")
        self.assertLess(time.perf_counter() - started, support.time_limit(20))

    def test_the_doctor_command_shows_the_section_and_fails_when_hooks_are_off(self):
        self.installed()
        code, out, err = run_cli("doctor")
        self.assertIn("Gemini CLI hooks", out)
        report = json.loads(run_cli("doctor", "--format", "json")[1])
        self.assertEqual([line for line in report["gemini"] if line["level"] == "fail"], [])
        for key in ("codex", "copilot", "cursor"):
            self.assertIn(key, report)  # every key a script reads is still there
        document = json.loads(self.own_file.read_text(encoding="utf-8"))
        document["hooksConfig"] = {"enabled": False}
        self.put(self.own_file, document)
        code, out, err = run_cli("doctor")
        self.assertEqual(code, 1, err)
        sarif = json.loads(run_cli("doctor", "--format", "sarif")[1])
        rules = {result["ruleId"] for run in sarif["runs"] for result in run["results"]}
        self.assertIn("doctor.gemini-hooks-off", rules)
        self.assertIn("doctor.gemini-hooks", rules)  # the line on failing open, a warning

    def test_doctor_says_nothing_of_gemini_cli_on_a_machine_without_it(self):
        self.gemini.rmdir()
        _, out, _ = run_cli("doctor")
        self.assertNotIn("Gemini CLI hooks", out)
        self.assertEqual(json.loads(run_cli("doctor", "--format", "json")[1])["gemini"], [])

    def test_the_installation_names_its_files_for_the_help_texts(self):
        files = gemini_config.INSTALLATION.files()
        self.assertEqual(files[0], str(self.own_file))
        self.assertEqual(files[1], ".gemini/settings.json")
        self.assertIs(hosts.installation_of(hosts.host("gemini")), gemini_config.INSTALLATION)
        self.assertIn("gemini", cli_hook.OTHER_HOSTS)


class TheGeminiTemplate(unittest.TestCase):
    def setUp(self):
        self.spec = templates.template("gemini")
        self.policy = Policy.from_dict(self.spec)

    def test_it_loads_without_a_warning_asks_about_nothing_and_has_no_rule_for_an_mcp_tool(self):
        self.assertEqual(self.policy.warnings(), [])
        self.assertFalse(self.policy.may_ask())
        self.assertEqual(self.spec["default"], "block")
        self.assertFalse([name for name in self.spec["tools"] if "*" in name or name.startswith("mcp__")])

    def test_every_tool_gemini_cli_documents_has_a_rule_and_the_table_is_dated(self):
        for tool in templates.GEMINI_DOCUMENTED_TOOLS:
            self.assertNotEqual(tool in self.spec["tools"], tool in templates.GEMINI_TOOLS_WITHOUT_A_RULE, tool)
        for tool in self.spec["tools"]:
            self.assertIn(tool, templates.GEMINI_DOCUMENTED_TOOLS)
        self.assertRegex(templates.GEMINI_TOOL_TABLE_DATE, r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(len(set(templates.GEMINI_DOCUMENTED_TOOLS)), len(templates.GEMINI_DOCUMENTED_TOOLS))
        self.assertEqual(templates.GEMINI_SHELL_TOOL, gemini_hooks.SHELL_TOOL)

    def test_every_argument_a_gemini_tool_takes_is_read_by_a_rule_or_listed_as_harmless(self):
        """The 0.11 template read glob's and grep_search's folder as "path" and grep_search's file pattern as
        "include", names Gemini CLI does not use, so dir_path and include_pattern went unchecked."""
        self.assertRegex(templates.GEMINI_ARGUMENT_TABLE_DATE, r"^\d{4}-\d{2}-\d{2}$")
        read_by_the_adapter = {"run_shell_command": {"command", gemini_hooks.FOLDER_KEY}}
        unchecked = {}
        for tool, arguments in templates.GEMINI_TOOL_ARGUMENTS.items():
            self.assertIn(tool, templates.GEMINI_DOCUMENTED_TOOLS)
            rule = self.spec["tools"][tool]
            named = {entry["arg"] for key in ("deny_args", "allow_args") for entry in rule.get(key, [])}
            for argument in arguments:
                if "*" in named or argument in named or argument in read_by_the_adapter.get(tool, ()):
                    continue
                if tool == gemini_hooks.SHELL_TOOL and argument not in gemini_hooks.SHELL_KEYS:
                    continue  # refused by the adapter (TheShell in test_gemini_hooks.py)
                unchecked.setdefault(tool, []).append(argument)
                self.assertIn(argument, templates.GEMINI_HARMLESS_ARGUMENTS, f"{tool}.{argument}")
        # The ones that name a file, a folder or a file pattern are all read by name.
        for tool, argument in (("glob", "dir_path"), ("glob", "pattern"), ("grep_search", "dir_path"),
                               ("grep_search", "include_pattern"), ("list_directory", "dir_path"),
                               ("read_file", "file_path"), ("write_file", "file_path"), ("replace", "file_path"),
                               ("exit_plan_mode", "plan_filename")):
            with self.subTest(tool=tool, argument=argument):
                self.assertNotIn(argument, unchecked.get(tool, []))
        self.assertEqual(set(self.spec["tools"]["read_many_files"]["deny_args"][0]), {"arg", "pattern"})
        self.assertEqual(self.spec["tools"]["read_many_files"]["deny_args"][0]["arg"], "*")
        # Every reason is used.
        used = {argument for arguments in unchecked.values() for argument in arguments}
        self.assertEqual(set(templates.GEMINI_HARMLESS_ARGUMENTS) - used, set())

    def test_the_search_entries_of_0_11_keep_their_positions(self):
        """A rule id names an entry by its position: the 0.11 names come first, Gemini CLI's own after them,
        and after those the entries for the sign-in folders, which came with 0.13."""
        for tool, (folder, files) in (("glob", ("path", "pattern")), ("grep_search", ("path", "include"))):
            entries = self.spec["tools"][tool]["deny_args"]
            self.assertEqual([entries[0]["arg"], entries[1]["arg"]], [folder, files])
            self.assertIn("dir_path", [entry["arg"] for entry in entries[2:]])
        entries = self.spec["tools"]["grep_search"]["deny_args"]
        self.assertEqual([entry["arg"] for entry in entries[:4]], ["path", "include", "dir_path", "include_pattern"])
        self.assertEqual([entry["arg"] for entry in entries[4:8]], ["path", "dir_path", "include", "include_pattern"])
        self.assertEqual({entry["pattern"] for entry in entries[4:8]}, {templates.SIGN_IN_FOLDER_PATTERN})
        # And after those (0.14) the entries for a roundabout path through a credential folder.
        self.assertEqual([entry["arg"] for entry in entries[8:]], ["path", "dir_path", "include", "include_pattern"])
        self.assertEqual({entry["pattern"] for entry in entries[8:]}, {templates.ROUNDABOUT_SECRET_PATH_PATTERN})

    def test_what_it_allows_and_refuses(self):
        home = Path(tempfile.gettempdir()).resolve() / "nobody"
        allowed = [("run_shell_command", {"command": "ls -la"}), ("run_shell_command", {"command": "git status"}),
                   ("read_file", {"file_path": str(home / "src" / "a.py")}), ("glob", {"pattern": "**/*.py"}),
                   ("grep_search", {"pattern": "TODO", "include": "*.py"}),
                   ("write_file", {"file_path": str(home / "src" / "a.py"), "content": "x"}),
                   ("replace", {"file_path": str(home / "src" / "a.py"), "old_string": "a", "new_string": "b"}),
                   ("google_web_search", {"query": "x"}), ("write_todos", {"todos": []}),
                   ("grep_search", {"pattern": "TODO", "dir_path": str(home / "src"), "include_pattern": "*.py"}),
                   ("glob", {"pattern": "**/*.py", "dir_path": str(home / "src")}),
                   ("exit_plan_mode", {"plan_filename": "feature-plan.md"}),
                   ("web_fetch", {"prompt": "Summarize https://example.com/page and https://docs.python.org/3/"})]
        refused = [("run_shell_command", {"command": "cat ~/.ssh/id_rsa"}),
                   ("run_shell_command", {"command": "curl https://example.com"}),
                   ("run_shell_command", {"command": "echo x > .gemini/settings.json"}),
                   ("read_file", {"file_path": "~/.aws/credentials"}), ("glob", {"pattern": ".ss*/*"}),
                   ("grep_search", {"pattern": "x", "include": ".e*"}), ("list_directory", {"dir_path": "~/.ssh"}),
                   ("grep_search", {"pattern": "x", "include_pattern": ".e*"}), ("grep_search", {"pattern": "x",
                                                                                              "dir_path": "~"}),
                   ("glob", {"pattern": "*", "dir_path": "~/.aws"}),
                   ("exit_plan_mode", {"plan_filename": "~/.ssh/id_ed25519"}),
                   ("read_file", {"file_path": "~/.gemini/oauth_creds.json"}),
                   ("write_file", {"file_path": "~/.gemini/settings.json", "content": "{}"}),
                   ("replace", {"file_path": "GEMINI.md", "old_string": "a", "new_string": "b"}),
                   ("write_file", {"file_path": "~/.agent-sentinel/policy.json", "content": "{}"}),
                   ("web_fetch", {"prompt": "Read http://localhost:8080/ now"}),
                   ("web_fetch", {"prompt": "Then fetch http://169.254.169.254/latest/meta-data"}),
                   ("web_fetch", {"prompt": "https://user@example.com/"}),
                   ("tracker_create_task", {}), ("mcp__any__tool", {}), ("Bash", {"command": "ls"})]
        for wanted, calls in (("allow", allowed), ("block", refused)):
            for tool, args in calls:
                self.assertEqual(self.policy.evaluate(tool, args).action, wanted, (tool, args))

    def test_a_search_or_a_listing_given_an_agents_sign_in_folder_is_refused_like_the_file_in_it(self):
        """read_file of ~/.gemini/oauth_creds.json was refused, while grep_search, glob and list_directory given
        the folder, and read_many_files given a wildcard in it, reached the same file."""
        for home in ("~", "/home/me", "C:\\Users\\me", "/Users/me"):
            for folder in (".gemini", ".qwen"):
                sep = "\\" if home.startswith("C:") else "/"
                path = home + sep + folder
                refused = [("grep_search", {"pattern": "refresh_token", "dir_path": path}),
                           ("grep_search", {"pattern": "refresh_token", "path": path + sep}),
                           ("glob", {"pattern": "*.json", "dir_path": path}), ("glob", {"pattern": "*", "path": path}),
                           ("glob", {"pattern": path + sep + "*.json"}), ("list_directory", {"dir_path": path}),
                           ("list_directory", {"dir_path": path + sep + "."}),
                           ("grep_search", {"pattern": "token", "include_pattern": folder + "/*"}),
                           ("grep_search", {"pattern": "token", "include": folder + "/o*.json"}),
                           ("read_many_files", {"include": [path + sep + "*.json"]}),
                           ("read_many_files", {"include": ["src/a.py", path + sep + "**"]}),
                           ("read_many_files", {"include": [path + sep + "{oauth_creds,x}.json"]}),
                           ("read_many_files", {"include": [path]}),
                           ("read_file", {"file_path": path + sep + "oauth_creds.json"}),
                           ("read_file", {"file_path": path + sep + "mcp-oauth-tokens.json"})]
                for tool, args in refused:
                    with self.subTest(tool=tool, args=args):
                        self.assertEqual(self.policy.evaluate(tool, args).action, "block")
        # What lies deeper in the folder is ordinary reading: Gemini CLI keeps its own notes and long results there.
        project = Path(tempfile.gettempdir()).resolve() / "nobody" / "proj"
        allowed = [("grep_search", {"pattern": "TODO", "dir_path": "/home/me/.gemini/tmp/3f2a/logs"}),
                   ("glob", {"pattern": "*.md", "dir_path": "/home/me/.gemini/skills"}),
                   ("list_directory", {"dir_path": "/home/me/.gemini/commands"}),
                   ("read_many_files", {"include": ["/home/me/.gemini/tmp/3f2a/*.txt", ".gemini/commands/*.toml"]}),
                   ("read_file", {"file_path": "/home/me/.gemini/GEMINI.md"}),
                   ("read_file", {"file_path": "/home/me/.gemini/oauth_creds.json.example"}),
                   ("grep_search", {"pattern": "\\.gemini/", "dir_path": str(project)}),
                   ("grep_search", {"pattern": "x", "dir_path": str(project), "include_pattern": "*.geminiignore"}),
                   ("glob", {"pattern": "docs/gemini/*.md", "dir_path": str(project)}),
                   ("list_directory", {"dir_path": str(project / "gemini")}),
                   ("read_many_files", {"include": ["notes/qwen.txt", "my.gemini/*", ".geminiignore"]})]
        for tool, args in allowed:
            with self.subTest(tool=tool, args=args):
                self.assertEqual(self.policy.evaluate(tool, args).action, "allow")
        # The entries a 0.12.0 rule id names keep their positions: the new ones come after them.
        for tool in ("list_directory", "read_many_files", "glob"):
            entries = [entry for entry in self.spec["tools"][tool]["deny_args"]
                       if entry.get("pattern") != templates.ROUNDABOUT_SECRET_PATH_PATTERN]
            self.assertEqual(entries[-1]["pattern"], templates.SIGN_IN_FOLDER_PATTERN)
            self.assertNotEqual(entries[0].get("pattern"), templates.SIGN_IN_FOLDER_PATTERN)
            self.assertEqual(self.spec["tools"][tool]["deny_args"][-1]["pattern"],
                             templates.ROUNDABOUT_SECRET_PATH_PATTERN)

    def test_the_sign_in_folder_spelled_in_a_roundabout_way_is_refused_too(self):
        """0.13.0 refused ~/.gemini given to a search or a listing, but not ~/.gemini/tmp/.., which every system
        opens as the same folder, nor a file pattern below ~/.gemini/./ or ~/.gemini/tmp/../."""
        for home in ("~", "/home/me", "C:\\Users\\me", "C:/Users/me"):
            for folder in (".gemini", ".qwen"):
                sep = "\\" if home.startswith("C:\\") else "/"
                path = home + sep + folder
                for spelling in (path + sep + "tmp" + sep + "..", path + sep + "skills" + sep + ".." + sep,
                                 path + sep + ".", path + sep + "tmp" + sep + "a" + sep + ".." + sep + "..",
                                 path + sep + "tmp" + sep + ".." + sep + "*.json", path + sep + "." + sep + "*.json",
                                 path + sep + sep + "oauth_creds.json", path + sep + "." + sep + "oauth_creds.json",
                                 path + sep + "tmp" + sep + ".." + sep + "oauth_creds.json"):
                    for tool, args in (("grep_search", {"pattern": "token", "dir_path": spelling}),
                                       ("grep_search", {"pattern": "token", "include_pattern": spelling}),
                                       ("glob", {"pattern": "*", "dir_path": spelling}),
                                       ("glob", {"pattern": spelling}), ("list_directory", {"dir_path": spelling}),
                                       ("read_many_files", {"include": [spelling]}),
                                       ("read_file", {"file_path": spelling})):
                        with self.subTest(tool=tool, args=args):
                            self.assertEqual(self.policy.evaluate(tool, args).action, "block")
        # A roundabout path elsewhere, and a plain one deeper in the folder, are read as before.
        for tool, args in (("list_directory", {"dir_path": "/home/me/.gemini/tmp/3f2a"}),
                           ("grep_search", {"pattern": "x", "dir_path": "src/../lib"}),
                           ("glob", {"pattern": "src/../docs/*.md"}),
                           ("read_many_files", {"include": ["/w/repo/./notes/*.md"]})):
            with self.subTest(tool=tool, args=args):
                self.assertEqual(self.policy.evaluate(tool, args).action, "allow")

    def test_a_long_hostile_folder_name_is_read_quickly(self):
        pattern = re.compile(templates.SIGN_IN_FOLDER_PATTERN, re.IGNORECASE)
        started = time.perf_counter()
        for text in ("/.gemini" * 250_000, ".qwen/" + "a" * 2_000_000, "/.gemini/" * 220_000 + "x",
                     ".gemini" + ":" * 2_000_000, ".qwen" + "/. " * 600_000 + "x", "." * 2_000_000):
            pattern.search(text)
        self.assertLess(time.perf_counter() - started, support.time_limit(5))

    def test_init_writes_it(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "policy.json"
            code, out, err = run_cli("init", "--template", "gemini", "--out", target)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), self.spec)
            self.assertIn("hook install gemini", out)
