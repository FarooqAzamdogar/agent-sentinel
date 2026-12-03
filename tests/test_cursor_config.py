"""Cursor's hooks files (cursor_config.py), experimental: what `hook install cursor` writes, `hook uninstall`
takes out and `doctor` reads; the cursor template; Cursor's files in the table of agent configuration.

Every file is in a temporary home, and the enterprise hooks file is a stand-in (cli_support): nothing of a
real Cursor is read, and nothing starts one.
"""

import json
import os
import re
import shlex
import sys
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401
from cli_support import IsolatedHomeTest, run_cli

from agent_sentinel import __version__, cli_hook, commands, cursor_config, cursor_hooks, hosts, templates
from agent_sentinel.policy import Policy
from agent_sentinel.wrapping import PythonCheck

# A user folder with a space and an apostrophe, which the PowerShell line must hand on whole.
WINDOWS_WORDS = ["C:\\Program Files\\Python 3.13\\python.exe", "-I", "-m", "agent_sentinel", "hook", "cursor",
                 "--policy", "C:\\Users\\Ann O'Neil\\.agent-sentinel\\policy.json"]
POSIX_WORDS = ["/opt/my python/bin/python3", "-I", "-m", "agent_sentinel", "hook", "cursor",
               "--policy", "/home/ann o'neil/.agent-sentinel/policy.json"]
OTHERS_ENTRY = {"command": "./hooks/audit.sh", "timeout": 5}
EVENTS = ["sessionStart", "preToolUse", "postToolUse", "beforeShellExecution", "beforeMCPExecution",
          "beforeReadFile"]


class CursorHomeTest(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        check = mock.patch("agent_sentinel.cli_hook.this_python", return_value=PythonCheck(True, __version__))
        check.start()
        self.addCleanup(check.stop)
        self.policy = self.write("policy.json", templates.template("cursor"))
        self.cursor = self.user / ".cursor"
        self.cursor.mkdir()
        self.own_file = self.cursor / "hooks.json"

    def install(self, *args):
        return run_cli("hook", "install", "cursor", "--policy", self.policy, *args)

    def installed(self, *args):
        code, out, err = self.install("--apply", *args)
        self.assertEqual(code, 0, err)
        return json.loads(self.own_file.read_text(encoding="utf-8"))

    def put(self, path, document):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(document if isinstance(document, str) else json.dumps(document, indent=2), encoding="utf-8")
        return path

    def entries(self, **changes):
        """A hooks document with agent-sentinel's entries, as install writes them, changed as asked."""
        words = [sys.executable, *hosts.hook_words(cursor_config.HOST, True, "/p/policy.json", "/p/a.jsonl", "/p/s")]
        return {"version": 1, "hooks": cursor_config.hook_entries(words), **changes}

    def doctor(self, **more):
        return cursor_config.doctor_lines(**more)

    def levels(self, lines, level):
        return [text for found, text in lines if found == level]

    def said(self, lines, level, words):
        self.assertTrue(any(words in text for text in self.levels(lines, level)),
                        f"no {level} line says {words!r}: {lines}")


class TheCommandLineOfAHook(unittest.TestCase):
    def test_the_windows_line_calls_the_program_and_ends_with_its_exit_code(self):
        line = cursor_config.command_line(WINDOWS_WORDS, "win32")
        self.assertEqual(
            line,
            "& 'C:\\Program Files\\Python 3.13\\python.exe' '-I' '-m' 'agent_sentinel' 'hook' 'cursor' '--policy' "
            "'C:\\Users\\Ann O''Neil\\.agent-sentinel\\policy.json'; exit $LASTEXITCODE")
        # Only syntax that Windows PowerShell 5.1 and PowerShell 7 both read: the call operator, single quotes
        # (a quote inside doubled), a semicolon, and no "&&", "||", "?:" or "??".
        for later in ("&&", "||", "??", '"', "`"):
            self.assertNotIn(later, line)
        self.assertEqual(cursor_config.line_words(line, "win32"), WINDOWS_WORDS)

    def test_the_posix_line_is_quoted_for_a_posix_shell(self):
        line = cursor_config.command_line(POSIX_WORDS, "linux")
        self.assertEqual(shlex.split(line), POSIX_WORDS)
        self.assertNotIn("LASTEXITCODE", line)
        self.assertEqual(cursor_config.line_words(line, "linux"), POSIX_WORDS)

    def test_a_line_that_is_more_than_what_install_writes_reads_as_nothing(self):
        line = cursor_config.command_line(WINDOWS_WORDS, "win32")
        for other in (line[:-len(cursor_config.POWERSHELL_EXIT)], line + "; rm x", "& 'x'; " + line,
                      line.replace("; exit", "; exit 0 #"), "x" * (cursor_config.MAX_COMMAND_CHARS + 1)):
            with self.subTest(other=other[:60]):
                self.assertIsNone(cursor_config.line_words(other, "win32"))
        posix = cursor_config.command_line(POSIX_WORDS, "linux")
        for other in (posix + " ; rm x", posix + " | tee x", "cd /; " + posix):
            self.assertIsNone(cursor_config.line_words(other, "linux"))

    def test_an_entry_waits_the_written_time_and_fails_closed(self):
        entries = cursor_config.hook_entries(POSIX_WORDS, "linux")
        self.assertEqual(list(entries), EVENTS)
        for event, (entry,) in entries.items():
            self.assertEqual(set(entry), {"command", "timeout", "failClosed"})
            self.assertIs(entry["failClosed"], True)
            wanted = 30 if event == "postToolUse" else 4
            self.assertEqual(entry["timeout"], wanted)
            self.assertLess(entry["timeout"], 5) if event != "postToolUse" else None

    def test_an_entry_is_ours_only_when_it_runs_agent_sentinel_for_cursor(self):
        for platform in ("win32", "linux"):
            entry = cursor_config.hook_entry("preToolUse", WINDOWS_WORDS, platform)
            self.assertTrue(cursor_config.is_ours(entry), platform)
        for other in (OTHERS_ENTRY, {"command": 5}, "x", None,
                      {"command": cursor_config.command_line([*WINDOWS_WORDS[:5], "codex"], "linux")}):
            self.assertFalse(cursor_config.is_ours(other), other)

    def test_what_differs_from_what_install_writes_is_named(self):
        words = [sys.executable, *hosts.hook_words(cursor_config.HOST, True, "/p/policy.json", "/p/a", "/p/s")]
        entry = cursor_config.hook_entry("preToolUse", words)
        self.assertEqual(cursor_config.entry_problems("preToolUse", entry), [])
        cases = (({"failClosed": False}, "fail", "failClosed"), ({"failClosed": None}, "fail", "failClosed"),
                 ({"timeout": None}, "warn", "platform default"), ({"timeout": 0}, "fail", "no time"),
                 ({"timeout": "4"}, "warn", "no number"), ({"timeout": 9}, "warn", "writes 4"),
                 ({"matcher": "Shell"}, "fail", "matcher"), ({"type": "prompt"}, "fail", "type"),
                 ({"extra": 1}, "warn", "does not write"))
        for change, level, words in cases:
            with self.subTest(change=change):
                changed = {key: value for key, value in {**entry, **change}.items() if value is not None}
                problems = cursor_config.entry_problems("preToolUse", changed)
                self.assertTrue(any(found == level and words in text for found, text in problems), problems)
        self.assertEqual(cursor_config.entry_problems("afterFileEdit", entry)[0][0], "warn")
        # A line written by hand: on Windows, where Cursor runs it through PowerShell, it is not the line the
        # installer writes there; elsewhere it reads as words, which start agent-sentinel another way.
        plain = {**entry, "command": "agent-sentinel hook cursor"}
        for platform, level, words in (("win32", "fail", "is not the line"), ("linux", "warn", "another way")):
            with self.subTest(platform=platform):
                problems = cursor_config.entry_problems("preToolUse", plain, platform)
                self.assertTrue(any(found == level and words in text for found, text in problems), problems)

    def test_the_system_locations_are_told_by_their_text_on_every_system(self):
        for path in ("/etc/cursor/hooks.json", "C:\\ProgramData\\Cursor\\hooks.json",
                     "c:/programdata/cursor/hooks.json", "/Library/Application Support/Cursor/hooks.json"):
            self.assertTrue(cursor_config.is_system_location(path), path)
        for path in ("/home/a/.cursor/hooks.json", "/work/.cursor/hooks.json", "/etc/cursorx/hooks.json"):
            self.assertFalse(cursor_config.is_system_location(path), path)

    def test_where_the_enterprise_file_is_on_each_system(self):
        real = cursor_config.enterprise_file  # not patched: this class is no IsolatedHomeTest
        self.assertEqual(real({}, "linux"), "/etc/cursor/hooks.json")
        self.assertEqual(real({}, "darwin"), "/Library/Application Support/Cursor/hooks.json")
        self.assertEqual(real({"ProgramData": "C:\\ProgramData"}, "win32"), "C:\\ProgramData\\Cursor\\hooks.json")
        for environ in ({}, {"ProgramData": ""}, {"ProgramData": "C:\\a\x00b"}):
            self.assertIsNone(real(environ, "win32"))
        for path in (real({}, "linux"), real({}, "darwin"), real({"ProgramData": "C:\\ProgramData"}, "win32")):
            self.assertTrue(cursor_config.is_system_location(path), path)


class Installing(CursorHomeTest):
    def test_it_shows_the_change_to_the_users_file_and_writes_only_with_apply(self):
        code, out, err = self.install()
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        self.assertIn("hooks.json", out)
        self.assertIn("EXPERIMENTAL", out)
        self.assertIn("never run against Cursor", out)
        self.assertFalse(self.own_file.exists())
        document = self.installed()
        self.assertEqual(set(document), {"version", "hooks"})
        self.assertEqual(document["version"], 1)
        self.assertEqual(list(document["hooks"]), EVENTS)
        for event, entries in document["hooks"].items():
            self.assertEqual(len(entries), 1)
            self.assertIs(entries[0]["failClosed"], True)
            self.assertIn("timeout", entries[0])
            self.assertEqual(cursor_config.entry_problems(event, entries[0]), [])

    def test_the_entry_runs_this_python_with_full_paths(self):
        entry = self.installed()["hooks"]["preToolUse"][0]
        words = cursor_config.line_words(entry["command"])
        self.assertEqual(words[0], os.path.abspath(sys.executable))
        self.assertEqual(words[1:6], ["-I", "-m", "agent_sentinel", "hook", "cursor"])
        self.assertEqual(words[words.index("--policy") + 1], str(self.policy))
        for option in ("--audit", "--state-dir"):
            self.assertTrue(os.path.isabs(words[words.index(option) + 1]))
        self.assertEqual(entry["command"].endswith("; exit $LASTEXITCODE"), sys.platform == "win32")
        _, out, _ = self.install()
        self.assertIn("failClosed", out)
        self.assertIn("3.18 from 2026-12-14", out)

    def test_installing_twice_changes_nothing_the_second_time(self):
        first = self.installed()
        before = sorted(path.name for path in self.cursor.iterdir())
        code, out, err = self.install("--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing to change", out)
        self.assertEqual(json.loads(self.own_file.read_text(encoding="utf-8")), first)
        self.assertEqual(sorted(path.name for path in self.cursor.iterdir()), before)

    def test_installing_with_other_options_replaces_our_entries_and_keeps_a_backup(self):
        self.installed()
        document = self.installed("--no-log-args")
        for event in EVENTS:
            self.assertEqual(len(document["hooks"][event]), 1)
            self.assertIn("--no-log-args", document["hooks"][event][0]["command"])
        self.assertTrue([path for path in self.cursor.iterdir() if path != self.own_file])  # a backup

    def test_another_programs_entries_and_the_rest_of_the_file_are_kept(self):
        self.put(self.own_file, {"version": 1, "note": "theirs",
                                 "hooks": {"preToolUse": [OTHERS_ENTRY], "stop": [OTHERS_ENTRY]}})
        document = self.installed()
        self.assertEqual(document["note"], "theirs")
        self.assertEqual(document["hooks"]["stop"], [OTHERS_ENTRY])
        self.assertEqual(document["hooks"]["preToolUse"][0], OTHERS_ENTRY)
        self.assertTrue(cursor_config.is_ours(document["hooks"]["preToolUse"][1]))

    def test_a_damaged_file_is_refused_and_left_as_it_is(self):
        for text in ("{", '{"version": 2, "hooks": {}}', '{"hooks": {}}', '{"version": true, "hooks": {}}',
                     '{"version": 1, "hooks": []}', '{"version": 1, "hooks": {"preToolUse": {}}}',
                     '{"version": 1, "version": 1}'):
            with self.subTest(text=text):
                self.put(self.own_file, text)
                code, _, err = self.install("--apply")
                self.assertEqual(code, 2)
                self.assertTrue(err)
                self.assertEqual(self.own_file.read_text(encoding="utf-8"), text)

    def test_what_makes_no_sense_for_cursor_is_refused_or_said(self):
        code, _, err = self.install("--scan-subagent-reports")
        self.assertEqual(code, 2)
        self.assertIn("Claude Code", err)
        code, out, err = self.install("--scan-all-results")
        self.assertEqual(code, 0, err)
        self.assertIn("every tool's result is scanned always", out)
        self.assertEqual(self.install("--out", self.folder / "x.json")[0], 2)

    def test_the_enterprise_paths_are_never_written_to(self):
        for place in ("/etc/cursor/hooks.json", "/Library/Application Support/Cursor/hooks.json",
                      "C:\\ProgramData\\Cursor\\hooks.json"):
            if os.name != "nt" and place.startswith("C:"):
                continue  # a relative name there, which says nothing of the system's folder
            with self.subTest(place=place):
                code, _, err = self.install("--settings", place, "--apply")
                self.assertEqual(code, 2)
                self.assertIn("does not write", err)
                code, _, err = self.install("--managed", "--out", place)
                self.assertEqual(code, 2)
                self.assertIn("does not write there", err)

    def test_managed_writes_a_new_file_for_an_administrator_and_never_over_one(self):
        target = self.folder / "for-admin.json"
        code, out, err = self.install("--managed", "--out", target)
        self.assertEqual(code, 0, err)
        document = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual((document["version"], list(document["hooks"])), (1, EVENTS))
        self.assertIn("/etc/cursor/hooks.json", out)
        self.assertIn("ProgramData", out)
        self.assertFalse(self.own_file.exists())
        code, _, err = self.install("--managed", "--out", target)
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        for more in (("--managed",), ("--managed", "--out", self.folder / "b.json", "--apply"),
                     ("--managed", "--out", self.folder / "b.json", "--settings", self.own_file)):
            self.assertEqual(self.install(*more)[0], 2)
        self.assertFalse((self.folder / "b.json").exists())

    def test_a_policy_that_asks_or_names_sources_or_blocks_the_shell_is_said(self):
        _, out, _ = self.install()
        self.assertNotIn("Warning", out)
        spec = templates.template("claude-code")
        spec["tools"]["x"] = {"action": "allow", "sources": ["user"]}
        self.policy.write_text(json.dumps(spec), encoding="utf-8")
        _, out, _ = self.install()
        self.assertIn("blocks Cursor's own tool Shell", out)
        self.assertIn("\"ask\" is refused", out)
        self.assertIn("\"sources\"", out)

    def test_without_the_cursor_folder_nothing_is_made_and_the_error_says_what_to_do(self):
        self.cursor.rmdir()
        code, _, err = self.install("--apply")
        self.assertEqual(code, 2)
        self.assertIn("--settings", err)
        self.assertFalse(self.cursor.exists())

    def test_a_projects_file_is_warned_about_and_more_so_with_the_policy_inside(self):
        hooks = self.project / ".cursor"
        hooks.mkdir()
        code, out, err = self.install("--settings", hooks / "hooks.json", "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn(".cursor directory protection", out)
        self.assertNotIn("inside the project folder", out)
        self.assertTrue((hooks / "hooks.json").is_file())
        inside = self.project / "policy.json"
        inside.write_text(json.dumps(templates.template("cursor")), encoding="utf-8")
        _, out, _ = run_cli("hook", "install", "cursor", "--policy", inside, "--settings", hooks / "hooks.json")
        self.assertIn("the policy would be inside the project folder", out)
        _, out, _ = self.install()
        self.assertNotIn(".cursor directory protection", out)  # the user's own file


class Uninstalling(CursorHomeTest):
    def test_only_our_entries_go_and_the_rest_stays(self):
        self.put(self.own_file, {"version": 1, "note": "theirs", "hooks": {"preToolUse": [OTHERS_ENTRY]}})
        self.installed()
        code, out, err = run_cli("hook", "uninstall", "cursor", "--settings", self.own_file)
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        code, out, err = run_cli("hook", "uninstall", "cursor", "--settings", self.own_file, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(self.own_file.read_text(encoding="utf-8")),
                         {"version": 1, "note": "theirs", "hooks": {"preToolUse": [OTHERS_ENTRY]}})
        _, out, _ = run_cli("hook", "uninstall", "cursor", "--settings", self.own_file, "--apply")
        self.assertIn("Nothing to change", out)

    def test_a_file_with_only_ours_is_left_with_no_hook_and_says_so(self):
        self.installed()
        code, out, err = run_cli("hook", "uninstall", "cursor", "--settings", self.own_file, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(self.own_file.read_text(encoding="utf-8")), {"version": 1, "hooks": {}})
        self.assertIn("may be deleted", out)

    def test_a_missing_or_damaged_file_is_an_error(self):
        code, _, err = run_cli("hook", "uninstall", "cursor", "--settings", self.own_file, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("no file", err)
        self.put(self.own_file, "{")
        self.assertEqual(run_cli("hook", "uninstall", "cursor", "--settings", self.own_file, "--apply")[0], 2)
        self.assertEqual(self.own_file.read_text(encoding="utf-8"), "{")


class WhatDoctorSays(CursorHomeTest):
    def test_nothing_where_cursor_has_not_been_used(self):
        self.cursor.rmdir()
        self.assertEqual(self.doctor(), [])
        (self.project / ".cursor").mkdir()
        self.assertNotEqual(self.doctor(), [])

    def test_cursor_without_our_hooks_is_told_how_to_install_them(self):
        lines = self.doctor()
        self.assertEqual([level for level, _ in lines], ["info"])
        self.assertIn("hook install cursor", lines[0][1])

    def test_installed_hooks_are_reported_with_the_lines_of_their_own(self):
        self.installed()
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.said(lines, "info", "your own file")
        self.said(lines, "info", ", ".join(EVENTS))
        self.said(lines, "info", "lets the call run on Cursor unless its entry has \"failClosed\": true")
        self.said(lines, "info", "team dashboard cannot set \"failClosed\"")
        self.said(lines, "warn", "grok Terminal UI")
        self.said(lines, "warn", "[compat.cursor] hooks = false")
        self.said(lines, "info", "never run against Cursor")
        self.said(lines, "info", "3.12 from 2026-11-22")
        with mock.patch.dict(os.environ, {"GROK_CURSOR_HOOKS_ENABLED": "0"}):
            self.said(self.doctor(), "warn", "GROK_CURSOR_HOOKS_ENABLED is 0 here")

    def test_an_entry_without_fail_closed_or_a_timeout_is_said(self):
        document = self.entries()
        del document["hooks"]["preToolUse"][0]["failClosed"]
        del document["hooks"]["beforeReadFile"][0]["timeout"]
        self.put(self.own_file, document)
        lines = self.doctor()
        self.said(lines, "fail", "the preToolUse entry in")
        self.said(lines, "fail", "no \"failClosed\": true")
        self.said(lines, "fail", "no entry of agent-sentinel's that runs as installed is under preToolUse")
        self.said(lines, "warn", "it has no \"timeout\"")

    def test_an_event_left_out_is_said(self):
        document = self.entries()
        for event in ("beforeShellExecution", "postToolUse", "sessionStart"):
            del document["hooks"][event]
        self.put(self.own_file, document)
        lines = self.doctor()
        self.said(lines, "fail", "under beforeShellExecution")
        self.said(lines, "warn", "under postToolUse: what tools return is not scanned")
        self.said(lines, "warn", "under sessionStart")

    def test_a_project_only_install_is_flagged(self):
        self.put(self.project / ".cursor" / "hooks.json", self.entries())
        lines = self.doctor()
        self.said(lines, "info", "this project's file")
        self.said(lines, "warn", "only in this project's .cursor/hooks.json")
        self.installed()
        self.assertFalse(any("only in this project" in text for _, text in self.doctor()))

    def test_the_enterprise_file_is_read_from_its_stand_in(self):
        self.put(self.cursor_enterprise, self.entries())
        lines = self.doctor()
        self.said(lines, "ok", "enterprise hooks")
        self.said(lines, "info", "the enterprise file")
        self.assertEqual(self.levels(lines, "fail"), [])
        self.assertEqual(self.doctor(system=str(self.folder / "elsewhere.json"))[0][0], "info")

    def test_a_file_that_cannot_be_read_is_cannot_tell(self):
        self.put(self.own_file, "{")
        lines = self.doctor()
        self.said(lines, "warn", "cannot be read with certainty")
        self.said(lines, "warn", "no agent-sentinel hook was found")  # not "info": a file was not read
        self.put(self.own_file, self.entries(version=2))
        self.said(self.doctor(), "fail", "its \"version\" is not 1")

    def test_team_hooks_and_claude_codes_hooks_are_said(self):
        self.installed()
        (self.cursor / "managed" / "team_1" / "hooks").mkdir(parents=True)
        self.said(self.doctor(), "info", "holds team hooks from the dashboard")
        handler = {"type": "command", "command": "agent-sentinel hook claude-code --policy p.json"}
        for path in (self.project / ".claude" / "settings.json", self.user / ".claude" / "settings.json"):
            with self.subTest(path=path):
                self.put(path, {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [handler]}]}})
                self.said(self.doctor(), "warn", "Cursor runs them too")
                self.put(path, {"hooks": {"PreToolUse": [{"hooks": [OTHERS_ENTRY]}]}})
                self.assertFalse(any("Cursor runs them too" in text for _, text in self.doctor()))

    def test_the_doctor_command_shows_the_section_and_fails_on_an_entry_that_fails_open(self):
        self.installed()
        code, out, err = run_cli("doctor")
        self.assertIn("Cursor hooks", out)
        self.assertIn("experimental", out)
        report = json.loads(run_cli("doctor", "--format", "json")[1])
        self.assertEqual([line for line in report["cursor"] if line["level"] == "fail"], [])
        self.assertIn("copilot", report)  # every key a script reads is still there
        self.assertIn("codex", report)
        document = json.loads(self.own_file.read_text(encoding="utf-8"))
        document["hooks"]["preToolUse"][0]["failClosed"] = False
        self.put(self.own_file, document)
        code, out, err = run_cli("doctor")
        self.assertEqual(code, 1, err)
        sarif = json.loads(run_cli("doctor", "--format", "sarif")[1])
        rules = {result["ruleId"] for run in sarif["runs"] for result in run["results"]}
        self.assertIn("doctor.cursor-hooks-off", rules)
        self.assertIn("doctor.cursor-hooks", rules)  # the grok line, a warning

    def test_doctor_says_nothing_of_cursor_on_a_machine_without_it(self):
        self.cursor.rmdir()
        _, out, _ = run_cli("doctor")
        self.assertNotIn("Cursor hooks", out)
        self.assertEqual(json.loads(run_cli("doctor", "--format", "json")[1])["cursor"], [])

    def test_the_installation_names_its_files_for_the_help_texts(self):
        files = cursor_config.INSTALLATION.files()
        self.assertEqual(files[0], str(self.own_file))
        self.assertEqual(files[1], ".cursor/hooks.json")
        self.assertIs(hosts.installation_of(hosts.host("cursor")), cursor_config.INSTALLATION)
        self.assertIn("cursor", cli_hook.OTHER_HOSTS)


class TheCursorTemplate(unittest.TestCase):
    def setUp(self):
        self.spec = templates.template("cursor")
        self.policy = Policy.from_dict(self.spec)

    def test_it_loads_without_a_warning_asks_about_nothing_and_has_no_rule_for_an_mcp_tool(self):
        self.assertEqual(self.policy.warnings(), [])
        self.assertFalse(self.policy.may_ask())
        self.assertEqual(self.spec["default"], "block")
        self.assertFalse([name for name in self.spec["tools"] if "*" in name or "mcp" in name.lower()])

    def test_every_tool_cursor_documents_has_a_rule_and_the_table_is_dated(self):
        for tool in templates.CURSOR_DOCUMENTED_TOOLS:
            self.assertNotEqual(tool in self.spec["tools"], tool in templates.CURSOR_TOOLS_WITHOUT_A_RULE, tool)
        for tool in self.spec["tools"]:
            self.assertIn(tool, templates.CURSOR_DOCUMENTED_TOOLS)
        self.assertRegex(templates.CURSOR_TOOL_TABLE_DATE, r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(len(set(templates.CURSOR_DOCUMENTED_TOOLS)), len(templates.CURSOR_DOCUMENTED_TOOLS))
        self.assertEqual(templates.CURSOR_SHELL_TOOL, cursor_hooks.SHELL_TOOL)

    def test_only_the_shell_has_a_rule_that_names_an_argument(self):
        """The argument names of no other tool are recorded: the adapter refuses a rule that names one."""
        for tool, rule in self.spec["tools"].items():
            names = {entry["arg"] for entry in rule.get("deny_args", []) + rule.get("allow_args", [])}
            if tool == templates.CURSOR_SHELL_TOOL:
                self.assertEqual(names, {"command"}, tool)
            else:
                self.assertLessEqual(names, {"*"}, tool)
                self.assertNotIn("max_distinct", rule)
                self.assertNotIn(rule.get("other_args"), ("block", "ask"))

    def test_what_it_allows_and_refuses(self):
        allowed = [("Shell", {"command": "ls -la"}), ("Shell", {"command": "git status"}),
                   ("Read", {"path": "src/a.py"}), ("Grep", {"pattern": "TODO"}), ("Write", {"path": "src/a.py"}),
                   ("Delete", {"path": "build/x.o"}), ("Task", {"prompt": "x"}), ("WebSearch", {"q": "x"}),
                   ("WebFetch", {"url": "https://example.com/page"})]
        refused = [("Shell", {"command": "cat ~/.ssh/id_rsa"}), ("Shell", {"command": "curl https://example.com"}),
                   ("Shell", {"command": "echo x > .cursor/hooks.json"}),
                   ("Read", {"path": "/home/me/.aws/credentials"}), ("Grep", {"glob": ".ss*/*"}),
                   ("Write", {"path": "/home/me/.cursor/hooks.json"}), ("Delete", {"x": ".cursor/hooks.json"}),
                   ("Write", {"p": "/home/me/.agent-sentinel/policy.json"}),
                   ("WebFetch", {"url": "http://localhost:8080/"}), ("mcp__any__tool", {}), ("Bash", {"command": "ls"})]
        for wanted, calls in (("allow", allowed), ("block", refused)):
            for tool, args in calls:
                self.assertEqual(self.policy.evaluate(tool, args).action, wanted, (tool, args))

    def test_init_writes_it(self):
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "policy.json"
            code, out, err = run_cli("init", "--template", "cursor", "--out", target)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), self.spec)
            self.assertIn("hook install cursor", out)


class CursorsOwnFilesAreAgentConfiguration(unittest.TestCase):
    FILES = (".cursor/hooks.json", "/home/me/.cursor/hooks.json", "/etc/cursor/hooks.json",
             "C:\\ProgramData\\Cursor\\hooks.json", "/Library/Application Support/Cursor/hooks.json")

    def test_the_write_pattern_names_them(self):
        pattern = re.compile(templates.AGENT_CONFIG_PATTERN, re.IGNORECASE)
        for name in self.FILES:
            self.assertTrue(pattern.search(name), name)
            self.assertTrue(pattern.search(name.replace("/", "\\")), name)
        for other in ("src/hooks.json", "cursor/readme.md", "/etc/cursor.conf", "docs/cursor-hooks.md"):
            self.assertFalse(pattern.search(other), other)
        self.assertIn("~/.cursor", templates.HOME_CONFIG_ROOTS)

    def test_the_command_reader_counts_a_write_of_one_as_a_configuration_write(self):
        for name in self.FILES:
            windows = name.replace("/", "\\")
            quoted = shlex.quote(name)
            for command, shell in ((f"echo x > {quoted}", "bash"), (f"cp evil.json {quoted}", "bash"),
                                   (f"Set-Content '{windows}' x", "powershell")):
                reading = commands.read_command(command, shell)
                self.assertIn("config_write", {finding.kind for finding in reading.findings}, command)
        reading = commands.read_command("cat /etc/cursor/hooks.json")
        self.assertNotIn("config_write", {finding.kind for finding in reading.findings})


if __name__ == "__main__":
    unittest.main()
