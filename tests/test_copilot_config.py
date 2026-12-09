"""GitHub Copilot's hook files (copilot_config.py): what `hook install copilot` writes, `hook uninstall` takes
out and `doctor` reads; the copilot template; Copilot's files in the table of agent configuration.

Every file is in a temporary home, and the policy folder and the administrator's settings are stand-ins:
nothing of a real Copilot is read.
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

from agent_sentinel import __version__, cli_hook, commands, copilot_config, copilot_hooks, hosts, templates
from agent_sentinel.cli_common import CommandError
from agent_sentinel.policy import Policy
from agent_sentinel.wrapping import PythonCheck

WINDOWS_WORDS = ["C:\\Program Files\\Python 3.13\\python.exe", "-I", "-m", "agent_sentinel", "hook", "copilot",
                 "--policy", "C:\\Users\\A B\\.agent-sentinel\\policy.json", "--state-dir", "C:\\s\\state"]
POSIX_WORDS = ["/opt/my python/bin/python3", "-I", "-m", "agent_sentinel", "hook", "copilot",
               "--policy", "/home/a b/.agent-sentinel/policy.json", "--state-dir", "/home/it's/state"]
OTHERS_ENTRY = {"type": "command", "bash": "./scripts/audit.sh", "powershell": "./scripts/audit.ps1", "timeoutSec": 5}
EVENTS = ["sessionStart", "preToolUse", "postToolUse"]


class CopilotHomeTest(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        check = mock.patch("agent_sentinel.cli_hook.this_python", return_value=PythonCheck(True, __version__))
        check.start()
        self.addCleanup(check.stop)
        self.policy = self.write("policy.json", templates.template("copilot"))
        self.copilot = self.user / ".copilot"
        self.copilot.mkdir()
        self.own_file = self.copilot / "hooks" / "agent-sentinel.json"
        # Stand-ins for /etc/github-copilot/policy.d (and its Windows folder) and for managed-settings.json.
        self.system = self.folder / "policy.d"
        self.managed = self.folder / "managed-settings.json"
        for name, value in (("policy_folder", self.system), ("managed_settings_file", self.managed)):
            stand_in = mock.patch.object(copilot_config, name, side_effect=lambda *_a, _value=value, **_k: str(_value))
            stand_in.start()
            self.addCleanup(stand_in.stop)

    def install(self, *args):
        return run_cli("hook", "install", "copilot", "--policy", self.policy, *args)

    def installed(self, *args):
        code, out, err = self.install("--apply", *args)
        self.assertEqual(code, 0, err)
        return json.loads(self.own_file.read_text(encoding="utf-8"))

    def put(self, path, document):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(document if isinstance(document, str) else json.dumps(document, indent=2), encoding="utf-8")
        return path

    def doctor(self, version=None):
        return copilot_config.doctor_lines(version, system=str(self.system), managed=str(self.managed))

    def levels(self, lines, level):
        return [text for found, text in lines if found == level]

    def said(self, lines, level, words):
        self.assertTrue(any(words in text for text in self.levels(lines, level)),
                        f"no {level} line says {words!r}: {lines}")


class TheCommandLinesOfAHook(unittest.TestCase):
    def test_the_bash_line_quotes_each_word_for_a_posix_shell_and_reads_back_whole(self):
        line = copilot_config.posix_line(POSIX_WORDS)
        self.assertTrue(line.startswith("'/opt/my python/bin/python3' -I -m agent_sentinel hook copilot --policy "))
        self.assertEqual(shlex.split(line), POSIX_WORDS)
        hostile = ["a$b", "c`d`", "e;f", "g\nh", "*", ""]
        self.assertEqual(shlex.split(copilot_config.posix_line(hostile)), hostile)

    def test_the_powershell_line_calls_the_program_with_every_word_in_single_quotes(self):
        self.assertEqual(
            copilot_config.powershell_line(WINDOWS_WORDS),
            "& 'C:\\Program Files\\Python 3.13\\python.exe' '-I' '-m' 'agent_sentinel' 'hook' 'copilot' '--policy' "
            "'C:\\Users\\A B\\.agent-sentinel\\policy.json' '--state-dir' 'C:\\s\\state'")
        self.assertEqual(copilot_config.powershell_line(["py", "it's", "$env:X", "a;b", "`n", "(x)"]),
                         "& 'py' 'it''s' '$env:X' 'a;b' '`n' '(x)'")

    def test_a_word_powershell_would_not_hand_on_whole_is_refused(self):
        for word in ("", "C:\\dir\\", 'a"b', "a\nb", "a\rb", "a\u2019b", "a\u2018b", "a\x00b"):
            with self.subTest(word=word), self.assertRaises(CommandError):
                copilot_config.powershell_line(["python", word])

    def test_the_powershell_line_reads_back_whole_and_any_other_line_reads_as_nothing(self):
        for words in (WINDOWS_WORDS, POSIX_WORDS, ["py", "it's", "$env:X", "a;b"]):
            self.assertEqual(copilot_config.powershell_words(copilot_config.powershell_line(words)), words)
        self.assertEqual(copilot_config.powershell_words("python -I -m agent_sentinel hook copilot"),
                         ["python", "-I", "-m", "agent_sentinel", "hook", "copilot"])
        for line in ("& 'a' | 'b'", "& $python 'x'", '& "a b" c', "& 'unclosed", "& 'a''", "a; b", "a 'b'c", "a `\nb",
                     "& 'a' > out.txt", "& (x)"):
            with self.subTest(line=line):
                self.assertEqual(copilot_config.powershell_words(line), [])

    def test_an_entry_has_both_shells_names_its_event_and_waits_the_written_time(self):
        entries = copilot_config.hook_entries(POSIX_WORDS)
        self.assertEqual(list(entries), EVENTS)
        for event, (entry,) in entries.items():
            self.assertEqual(set(entry), {"type", "bash", "powershell", "timeoutSec"})
            self.assertEqual((entry["type"], entry["timeoutSec"]), ("command", copilot_config.HOOK_TIMEOUT_SECONDS))
            self.assertEqual(shlex.split(entry["bash"]), [*POSIX_WORDS, "--event", event])
            self.assertEqual(copilot_config.powershell_words(entry["powershell"]), [*POSIX_WORDS, "--event", event])
            self.assertEqual(copilot_config.named_event(entry), event)
            self.assertEqual(copilot_config.entry_problems(event, entry, platform="linux"), [])
            windows = copilot_config.hook_entry(event, WINDOWS_WORDS)
            self.assertEqual(copilot_config.entry_problems(event, windows, platform="win32"), [])
        self.assertGreater(copilot_config.HOOK_TIMEOUT_SECONDS, copilot_config.DEFAULT_TIMEOUT_SECONDS)
        self.assertEqual(set(EVENTS), set(copilot_hooks.EVENTS))  # what is installed is what the hook answers

    def test_an_entry_is_ours_only_when_a_command_of_it_starts_agent_sentinel_for_copilot(self):
        ours = copilot_config.hook_entry("preToolUse", POSIX_WORDS)
        self.assertTrue(copilot_config.is_ours(ours))
        self.assertTrue(copilot_config.is_ours({"type": "command", "bash": ours["bash"]}))
        self.assertTrue(copilot_config.is_ours({"type": "command", "powershell": ours["powershell"]}))
        self.assertTrue(copilot_config.is_ours({"type": "command", "command": ours["bash"]}))
        self.assertTrue(copilot_config.is_ours({"exec": POSIX_WORDS[0], "args": POSIX_WORDS[1:]}))
        self.assertTrue(copilot_config.is_ours({"bash": "agent-sentinel hook copilot --policy p --event preToolUse"}))
        codex = [word if word != "copilot" else "codex" for word in POSIX_WORDS]
        for other in (OTHERS_ENTRY, {"bash": "echo agent-sentinel hook copilot"}, {"bash": shlex.join(codex)},
                      {"bash": "agent-sentinel hook claude-code --policy p"}, {"bash": 7}, {}, None, "text", []):
            with self.subTest(other=other):
                self.assertFalse(copilot_config.is_ours(other))

    def test_what_differs_from_what_install_writes_is_named(self):
        entry = copilot_config.hook_entry("preToolUse", POSIX_WORDS)

        def problems(event="preToolUse", platform="linux", matcher=None, **changes):
            changed = {key: value for key, value in {**entry, **changes}.items() if value is not None}
            return copilot_config.entry_problems(event, changed, matcher, platform)

        self.assertEqual([level for level, _ in problems("PreToolUse")], ["fail"])
        self.assertIn("other payload", problems("PreToolUse")[0][1])
        self.assertEqual([level for level, _ in problems("permissionRequest")], ["warn"])
        # Its --event says preToolUse: a failure for the line this system runs, a warning for the other.
        self.assertEqual([level for level, _ in problems("postToolUse")], ["fail", "warn"])
        self.assertIn("--event", problems("postToolUse")[0][1])
        self.assertEqual([level for level, _ in problems(type="prompt")], ["fail"])
        self.assertEqual([level for level, _ in problems(timeoutSec=None)], ["warn"])
        self.assertIn("30 seconds", problems(timeoutSec=None)[0][1])
        self.assertEqual([level for level, _ in problems(timeoutSec=10)], ["warn"])
        self.assertEqual([level for level, _ in problems(timeoutSec="long")], ["warn"])
        self.assertEqual([level for level, _ in problems(timeoutSec=True)], ["warn"])
        self.assertEqual([level for level, _ in problems(timeoutSec=600)], ["warn"])
        self.assertEqual([level for level, _ in problems(timeoutSec=0)], ["fail"])
        self.assertIn("no time to answer", problems(timeoutSec=0)[0][1])
        self.assertEqual([level for level, _ in problems(matcher="bash")], ["fail"])
        self.assertEqual([level for level, _ in problems(matcher="bash|powershell")], ["fail"])
        after = copilot_config.entry_problems("postToolUse", copilot_config.hook_entry(
            "postToolUse", POSIX_WORDS), "never", "linux")  # a result no hook is run for is not scanned
        self.assertEqual([level for level, _ in after], ["fail"])
        self.assertIn("is not scanned", after[0][1])
        self.assertEqual([level for level, _ in problems("sessionStart", matcher="x", bash=entry["bash"].replace(
            "preToolUse", "sessionStart"), powershell=entry["powershell"].replace("preToolUse", "sessionStart"))],
            ["warn"])
        self.assertEqual([level for level, _ in problems(platform="linux", bash=None)], ["fail"])
        self.assertEqual([level for level, _ in problems(platform="linux", powershell=None)], ["warn"])
        found = problems(env={"X": "1"}, cwd="/nowhere")
        self.assertEqual([level for level, _ in found], ["warn", "warn"])
        self.assertIn("\"env\", a field", found[0][1])

    def test_a_command_line_is_held_whole_against_the_one_install_writes(self):
        """An entry is not healthy because one of its lines starts the hook: the line this system runs must be
        the hook's and nothing more, and the other one is a warning."""
        for platform, words, here, there in (("win32", WINDOWS_WORDS, "powershell", "bash"),
                                             ("linux", POSIX_WORDS, "bash", "powershell")):
            entry = copilot_config.hook_entry("preToolUse", words)
            self.assertEqual(copilot_config.line_words(here, entry[here]), [*words, "--event", "preToolUse"])

            def levels(**changes):
                return [level for level, _ in copilot_config.entry_problems("preToolUse", {**entry, **changes},
                                                                            None, platform)]

            self.assertEqual(levels(), [])
            self.assertEqual(levels(**{here: "exit 0"}), ["fail"])
            self.assertEqual(levels(**{there: "exit 0"}), ["warn"])
            for tail in (" | Out-Null; exit 0", " >/dev/null; exit 0", "; exit 0", " || true", " 2>&1"):
                with self.subTest(platform=platform, tail=tail):
                    self.assertIsNone(copilot_config.line_words(here, entry[here] + tail))
                    self.assertEqual(levels(**{here: entry[here] + tail}), ["fail"])
                    self.assertEqual(levels(**{there: entry[there] + tail}), ["warn"])
            # "command" is the line for a system that has none of its own: judged as that system's.
            only = {key: value for key, value in entry.items() if key not in ("bash", "powershell")}
            found = copilot_config.entry_problems("preToolUse", {**only, "command": entry[here]}, None, platform)
            self.assertEqual(found, [])
            found = copilot_config.entry_problems("preToolUse", {**only, "command": "exit 0"}, None, platform)
            self.assertEqual([level for level, _ in found], ["fail"])

    def test_words_install_does_not_write_are_a_warning(self):
        by_name = ["python3", *POSIX_WORDS[1:]]
        script = ["agent-sentinel", *POSIX_WORDS[4:]]
        more = [*POSIX_WORDS, "--monitor"]
        for words, said in ((by_name, "by name"), (script, "another way"), (more, "--monitor")):
            found = copilot_config.entry_problems("preToolUse", copilot_config.hook_entry("preToolUse", words), None,
                                                  "linux")
            self.assertEqual({level for level, _ in found}, {"warn"}, words)
            self.assertIn(said, found[0][1])

    def test_the_system_locations_are_told_by_their_text_on_every_system(self):
        for path in ("/etc/github-copilot/policy.d/a.json", "/etc/github-copilot/managed-settings.json",
                     "C:\\ProgramData\\GitHub\\Copilot\\policy.d\\a.json", "c:/programdata/github/copilot/policy.d",
                     "C:\\Program Files\\GitHubCopilot\\managed-settings.json",
                     "/Library/Application Support/GitHubCopilot/managed-settings.json",
                     "C:\\etc\\github-copilot\\policy.d\\x.json"):
            self.assertTrue(copilot_config.is_system_location(path), path)
        for path in ("/home/me/.copilot/hooks/agent-sentinel.json", "C:\\Users\\me\\.copilot\\hooks\\a.json",
                     "/work/repo/.github/hooks/a.json", "/tmp/out/policy.d/a.json"):
            self.assertFalse(copilot_config.is_system_location(path), path)


class Installing(CopilotHomeTest):
    def test_it_shows_the_change_to_its_own_file_and_writes_only_with_apply(self):
        code, out, err = self.install()
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        self.assertIn("agent-sentinel.json", out)
        self.assertIn("not run against Copilot", out)
        self.assertFalse(self.own_file.parent.exists())
        document = self.installed()
        self.assertEqual(set(document), {"version", "hooks"})
        self.assertEqual(document["version"], 1)
        self.assertEqual(list(document["hooks"]), EVENTS)
        for event, entries in document["hooks"].items():
            self.assertEqual(len(entries), 1)
            self.assertNotIn("matcher", entries[0])
            self.assertEqual(copilot_config.entry_problems(event, entries[0]), [])

    def test_the_entry_runs_this_python_with_full_paths_and_says_how_long_copilot_waits(self):
        entry = self.installed()["hooks"]["preToolUse"][0]
        words = shlex.split(entry["bash"])
        self.assertEqual(words[0], os.path.abspath(sys.executable))
        self.assertEqual(words[1:6], ["-I", "-m", "agent_sentinel", "hook", "copilot"])
        self.assertEqual(words[words.index("--policy") + 1], str(self.policy))
        for option in ("--audit", "--state-dir"):
            self.assertTrue(os.path.isabs(words[words.index(option) + 1]))
        self.assertEqual(words[-2:], ["--event", "preToolUse"])
        self.assertEqual(copilot_config.powershell_words(entry["powershell"]), words)
        self.assertEqual(entry["timeoutSec"], 120)
        _, out, _ = self.install()
        self.assertIn("lets the call run", out)

    def test_installing_twice_changes_nothing_the_second_time(self):
        first = self.installed()
        before = sorted(path.name for path in self.own_file.parent.iterdir())
        code, out, err = self.install("--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing to change", out)
        self.assertEqual(json.loads(self.own_file.read_text(encoding="utf-8")), first)
        self.assertEqual(sorted(path.name for path in self.own_file.parent.iterdir()), before)

    def test_installing_with_other_options_replaces_our_entries_and_adds_none(self):
        self.installed()
        document = self.installed("--no-log-args")
        for event in EVENTS:
            self.assertEqual(len(document["hooks"][event]), 1)
            self.assertIn("--no-log-args", document["hooks"][event][0]["bash"])
        self.assertTrue([path for path in self.own_file.parent.iterdir() if path != self.own_file])  # a backup

    def test_another_programs_entries_and_the_rest_of_a_named_file_are_kept(self):
        target = self.put(self.copilot / "hooks" / "team.json", {
            "version": 1, "note": "ours", "hooks": {"preToolUse": [OTHERS_ENTRY], "agentStop": [OTHERS_ENTRY]}})
        code, out, err = self.install("--settings", target, "--apply")
        self.assertEqual(code, 0, err)
        document = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(document["note"], "ours")
        self.assertEqual(document["hooks"]["agentStop"], [OTHERS_ENTRY])
        self.assertEqual(document["hooks"]["preToolUse"][0], OTHERS_ENTRY)
        self.assertTrue(copilot_config.is_ours(document["hooks"]["preToolUse"][1]))
        self.assertFalse(self.own_file.exists())

    def test_a_file_that_is_no_hooks_file_is_refused_and_left_as_it_is(self):
        for text in ("{", '{"version": 2, "hooks": {}}', '{"hooks": {}}', '{"version": true, "hooks": {}}',
                     '{"version": 1, "hooks": []}', '{"version": 1, "hooks": {"preToolUse": {}}}',
                     '{"version": 1, "version": 1}'):
            with self.subTest(text=text):
                target = self.put(self.copilot / "hooks" / "broken.json", text)
                code, _, err = self.install("--settings", target, "--apply")
                self.assertEqual(code, 2)
                self.assertTrue(err)
                self.assertEqual(target.read_text(encoding="utf-8"), text)

    def test_what_makes_no_sense_for_copilot_is_refused_or_said(self):
        code, _, err = self.install("--scan-subagent-reports")
        self.assertEqual(code, 2)
        self.assertIn("Claude Code", err)
        code, out, err = self.install("--scan-all-results")
        self.assertEqual(code, 0, err)
        self.assertIn("every tool's result is scanned always", out)
        code, _, err = self.install("--out", self.folder / "x.json")
        self.assertEqual(code, 2)

    def test_the_folders_an_administrator_owns_are_never_written_to(self):
        for place in ("/etc/github-copilot/policy.d/agent-sentinel.json",
                      "C:\\ProgramData\\GitHub\\Copilot\\policy.d\\agent-sentinel.json"):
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
        self.assertIn("policy.d", out)
        self.assertIn("past its timeout lets the call run", out)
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
        self.assertIn("autopilot mode refuse the call", out)
        spec = templates.template("codex")
        spec["tools"]["x"] = {"action": "allow", "sources": ["user"]}
        self.policy.write_text(json.dumps(spec), encoding="utf-8")
        _, out, _ = self.install()
        self.assertIn("blocks Copilot's own tools bash, powershell", out)
        self.assertIn("\"sources\"", out)

    def test_without_copilots_folder_nothing_is_made_and_the_error_says_what_to_do(self):
        self.copilot.rmdir()
        code, _, err = self.install("--apply")
        self.assertEqual(code, 2)
        self.assertIn("--settings", err)
        self.assertFalse(self.copilot.exists())

    def test_copilot_home_moves_the_file_and_one_that_is_no_full_path_is_refused(self):
        moved = self.folder / "elsewhere"
        moved.mkdir()
        with mock.patch.dict(os.environ, {"COPILOT_HOME": str(moved)}):
            code, _, err = self.install("--apply")
            self.assertEqual(code, 0, err)
            self.assertTrue((moved / "hooks" / "agent-sentinel.json").is_file())
        self.assertFalse(self.own_file.exists())
        with mock.patch.dict(os.environ, {"COPILOT_HOME": "relative/folder"}):
            code, _, err = self.install("--apply")
            self.assertEqual(code, 2)
            self.assertIn("COPILOT_HOME", err)

    def test_a_repositorys_file_is_warned_about_and_more_so_with_the_policy_inside(self):
        hooks = self.project / ".github" / "hooks"
        hooks.mkdir(parents=True)
        code, out, err = self.install("--settings", hooks / "agent-sentinel.json")
        self.assertEqual(code, 0, err)
        self.assertIn("only once the folder is trusted", out)
        self.assertNotIn("inside the project folder", out)
        inside = self.project / "policy.json"
        inside.write_text(json.dumps(templates.template("copilot")), encoding="utf-8")
        code, out, err = run_cli("hook", "install", "copilot", "--policy", inside, "--settings",
                                 hooks / "agent-sentinel.json")
        self.assertIn("the policy would be inside the project folder", out)


class Uninstalling(CopilotHomeTest):
    def test_only_our_entries_go_and_the_rest_stays(self):
        target = self.put(self.copilot / "hooks" / "team.json", {
            "version": 1, "note": "ours", "hooks": {"preToolUse": [OTHERS_ENTRY]}})
        self.assertEqual(self.install("--settings", target, "--apply")[0], 0)
        code, out, err = run_cli("hook", "uninstall", "copilot", "--settings", target)
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        code, out, err = run_cli("hook", "uninstall", "copilot", "--settings", target, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")),
                         {"version": 1, "note": "ours", "hooks": {"preToolUse": [OTHERS_ENTRY]}})
        code, out, err = run_cli("hook", "uninstall", "copilot", "--settings", target, "--apply")
        self.assertIn("Nothing to change", out)

    def test_its_own_file_is_left_with_no_hook_and_says_so(self):
        self.installed()
        code, out, err = run_cli("hook", "uninstall", "copilot", "--settings", self.own_file, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(self.own_file.read_text(encoding="utf-8")), {"version": 1, "hooks": {}})
        self.assertIn("may be deleted", out)

    def test_a_missing_or_damaged_file_is_an_error(self):
        code, _, err = run_cli("hook", "uninstall", "copilot", "--settings", self.own_file, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("no file", err)
        target = self.put(self.copilot / "hooks" / "broken.json", "{")
        self.assertEqual(run_cli("hook", "uninstall", "copilot", "--settings", target, "--apply")[0], 2)
        self.assertEqual(target.read_text(encoding="utf-8"), "{")


class WhatDoctorSays(CopilotHomeTest):
    def entries(self, **changes):
        """A hooks document with agent-sentinel's entries, as install writes them, changed as asked."""
        words = [sys.executable, *hosts.hook_words(copilot_config.HOST, True, "/p/policy.json", "/p/a.jsonl", "/p/s")]
        return {"version": 1, "hooks": copilot_config.hook_entries(words), **changes}

    def test_nothing_where_copilot_has_not_been_used(self):
        self.copilot.rmdir()
        self.assertEqual(self.doctor(), [])
        (self.project / ".github" / "hooks").mkdir(parents=True)
        self.assertNotEqual(self.doctor(), [])

    def test_copilot_without_our_hooks_is_told_how_to_install_them(self):
        lines = self.doctor()
        self.assertEqual([level for level, _ in lines], ["info"])
        self.assertIn("hook install copilot", lines[0][1])

    def test_installed_hooks_are_reported_with_what_holds_for_a_users_file(self):
        self.installed()
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.said(lines, "info", "sessionStart, preToolUse, postToolUse")
        self.said(lines, "ok", "run in every folder, trusted or not")
        self.said(lines, "info", "not run against Copilot")
        self.said(lines, "info", "agent-sentinel wrap")

    def test_the_timeout_has_a_line_of_its_own_whenever_the_hooks_are_installed(self):
        self.installed()
        own = [text for _, text in self.doctor() if text.startswith("a hook that runs past its timeout lets the call "
                                                                    "run on GitHub Copilot")]
        self.assertEqual(len(own), 1)
        self.assertIn("no setting changes that", own[0])
        self.said(self.doctor(), "warn", "a hook that runs past its timeout lets the call run")

    def test_a_hooks_file_that_switches_itself_off_is_a_failure(self):
        self.put(self.own_file, self.entries(disableAllHooks=True))
        lines = self.doctor()
        self.said(lines, "fail", "switched off")
        self.said(lines, "fail", "no tool call is checked before it runs")
        self.put(self.own_file, self.entries(disableAllHooks="yes"))
        lines = self.doctor()
        self.said(lines, "fail", "is no true or false")
        self.put(self.own_file, self.entries(disableAllHooks=False))
        self.assertEqual(self.levels(self.doctor(), "fail"), [])

    def test_a_repository_that_switches_all_hooks_off_is_a_failure_for_a_users_hooks(self):
        self.installed()
        for parts in copilot_config.PROJECT_SETTINGS:
            with self.subTest(parts=parts):
                path = self.put(self.project.joinpath(*parts), {"disableAllHooks": True})
                self.said(self.doctor(), "fail", "skips every hook from every other source")
                self.put(path, {"disableAllHooks": [1]})
                self.said(self.doctor(), "fail", "cannot tell whether hooks are switched off")
                self.put(path, '{"disableAllHooks": false, "a": 1, "a": 2}')
                self.said(self.doctor(), "fail", "a file that can switch agent-sentinel's hooks off")
                path.unlink()
        for parts in copilot_config.PROJECT_LOCAL_SETTINGS:
            with self.subTest(parts=parts):
                path = self.put(self.project.joinpath(*parts), {"disableAllHooks": True})
                # Not known to be read from this file, so it counts as set: a failure, as for Claude Code.
                self.said(self.doctor(), "fail", "does not say whether it reads the switch from this file")
                self.put(path, {"disableAllHooks": "x"})
                self.said(self.doctor(), "fail", "cannot tell whether hooks are switched off")
                path.unlink()
        self.assertEqual(self.levels(self.doctor(), "fail"), [])

    def test_policy_hooks_are_not_switched_off_by_a_repository_or_by_managed_only(self):
        self.put(self.system / "agent-sentinel.json", self.entries())
        self.put(self.project / ".github" / "copilot" / "settings.json", {"disableAllHooks": True})
        self.put(self.managed, {"allowManagedHooksOnly": True})
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.said(lines, "ok", "policy hooks")
        # Nor does what cannot be read of those files count against policy hooks.
        self.put(self.project / ".github" / "copilot" / "settings.json", "{")
        self.put(self.managed, {"allowManagedHooksOnly": "on"})
        self.put(self.copilot / "settings.json", {"disableAllHooks": True})
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.said(lines, "warn", "cannot be read with certainty")
        self.put(self.project / ".github" / "copilot" / "settings.json", {"disableAllHooks": True})
        self.put(self.managed, {"allowManagedHooksOnly": True})
        (self.copilot / "settings.json").unlink()
        lines = self.doctor()
        self.said(lines, "info", "Policy hooks are not affected")
        self.said(lines, "warn", "past its timeout lets the call run")

    def test_an_administrator_who_allows_only_managed_hooks_switches_a_users_off(self):
        self.installed()
        for key in copilot_config.MANAGED_ONLY_SWITCHES:
            self.put(self.managed, {key: True})
            self.said(self.doctor(), "fail", f'"{key}": true')
            self.put(self.managed, {key: "on"})
            self.said(self.doctor(), "fail", "cannot tell whether a user's hooks run")
        self.put(self.managed, "{")
        self.said(self.doctor(), "fail", "cannot be read with certainty")

    def test_whether_a_repositorys_folder_is_trusted_is_said_to_be_unknown(self):
        self.put(self.project / ".github" / "hooks" / "agent-sentinel.json", self.entries())
        self.put(self.copilot / "config.json", {"trusted_folders": [str(self.project)]})
        lines = self.doctor()
        self.said(lines, "warn", "cannot tell whether this folder is trusted")
        self.said(lines, "info", "this repository's file")
        self.assertEqual(self.levels(lines, "fail"), [])

    def test_a_file_that_cannot_be_read_is_cannot_tell_and_counts_against(self):
        self.put(self.copilot / "hooks" / "broken.json", "{")
        lines = self.doctor()
        self.said(lines, "warn", "cannot be read with certainty")
        self.said(lines, "warn", "no agent-sentinel hook was found")  # not "info": a file was not read
        self.installed()
        self.put(self.project / ".github" / "copilot" / "settings.json", '{"disableAllHooks": true, "a": 1, "a": 2}')
        self.said(self.doctor(), "fail", "cannot be read with certainty")
        (self.project / ".github" / "copilot" / "settings.json").unlink()
        self.put(self.copilot / "settings.json", "{")  # the user's settings may hold the switch too
        self.said(self.doctor(), "fail", "cannot be read with certainty")
        (self.copilot / "settings.json").unlink()
        self.put(self.copilot / "hooks" / "broken.json", "{")  # another hooks file switches nothing off
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.said(lines, "warn", "cannot be read with certainty")

    def test_claude_codes_hooks_in_a_repositorys_settings_are_warned_about(self):
        handler = {"type": "command", "command": "agent-sentinel hook claude-code --policy p.json"}
        self.put(self.project / ".claude" / "settings.json",
                 {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [handler]}]}})
        self.said(self.doctor(), "warn", "Copilot's tool calls are denied")
        self.put(self.project / ".claude" / "settings.json", {"hooks": {"PreToolUse": [{"hooks": [OTHERS_ENTRY]}]}})
        self.assertFalse(any("are denied" in text for _, text in self.doctor()))

    def test_an_entry_that_differs_from_what_install_writes_is_named(self):
        document = self.entries()
        document["hooks"]["preToolUse"][0]["timeoutSec"] = 5
        self.put(self.own_file, document)
        self.said(self.doctor(), "warn", "the preToolUse entry in")
        document["hooks"] = {"PreToolUse": document["hooks"]["preToolUse"]}
        self.put(self.own_file, document)
        lines = self.doctor()
        self.said(lines, "fail", "other payload")
        self.said(lines, "fail", "no tool call is checked before it runs")
        inline = {"hooks": {"preToolUse": [{"matcher": "bash", "hooks": self.entries()["hooks"]["preToolUse"]}]}}
        self.own_file.unlink()
        self.put(self.copilot / "settings.json", inline)
        self.said(self.doctor(), "fail", "its matcher is bash")

    def test_a_disabled_entry_is_not_reported_as_healthy(self):
        """What the review found: each of these left doctor without a failure."""
        written = self.installed()
        self.assertEqual(self.levels(self.doctor(), "fail"), [])  # as installed: healthy
        here = "powershell" if sys.platform == "win32" else "bash"

        def changed(change):
            document = json.loads(json.dumps(written))
            for entries in document["hooks"].values():
                change(entries[0])
            self.put(self.own_file, document)
            return self.doctor()

        self.said(changed(lambda entry: entry.update({here: "exit 0"})), "fail", "is not the command line")
        self.said(changed(lambda entry: entry.update({here: entry[here] + " | Out-Null; exit 0"})), "fail",
                  "more than the hook's command is on the line")
        self.said(changed(lambda entry: entry.update(matcher="never")), "fail", "is not scanned")
        lines = changed(lambda entry: entry.update(env={"A": "1"}, cwd="/nowhere"))
        self.assertEqual(self.levels(lines, "fail"), [])
        self.said(lines, "warn", "a field `hook install copilot` does not write")
        self.said(lines, "warn", "Install the hooks again: agent-sentinel hook install copilot")
        changed(lambda entry: entry.update({here: "exit 0"}))
        self.assertEqual(run_cli("doctor")[0], 1)
        self.put(self.own_file, written)
        self.assertEqual(run_cli("doctor")[0], 0)  # a healthy installation still ends with 0

    def test_the_users_settings_switch_counts_as_set(self):
        self.installed()
        self.put(self.copilot / "settings.json", {"disableAllHooks": True})
        self.said(self.doctor(), "fail", "does not say what the switch does in a user's settings")
        self.assertEqual(run_cli("doctor")[0], 1)
        self.put(self.copilot / "settings.json", {"disableAllHooks": 1})
        self.said(self.doctor(), "fail", "cannot tell whether your hooks run")
        self.put(self.copilot / "settings.json", {"disableAllHooks": False})
        self.assertEqual(self.levels(self.doctor(), "fail"), [])
        self.assertEqual(run_cli("doctor")[0], 0)

    def test_the_version_is_judged_when_it_is_given_and_asked_for_when_not(self):
        self.installed()
        self.said(self.doctor(), "info", "--copilot-version")
        self.said(self.doctor((0, 0, 400)), "fail", "older than 0.0.422")
        self.said(self.doctor((1, 0, 3)), "fail", "older than 1.0.4")
        self.said(self.doctor((1, 0, 119)), "ok", "still lets it run")
        judged = copilot_config._version_lines  # by system: a PowerShell hook's exit code came later
        self.said(judged((1, 0, 56), "linux"), "warn", "older than 1.0.57")
        self.said(judged((1, 0, 60), "linux"), "ok", "Copilot CLI 1.0.60")
        # Autopilot refuses an "ask" only from 1.0.97 on.
        self.said(self.doctor(), "info", "from 1.0.97 on")
        for old in ((1, 0, 4), (1, 0, 60), (1, 0, 96)):
            self.said(judged(old, "linux"), "warn", "is not known to be refused")
        self.said(judged((1, 0, 96), "win32"), "warn", "older than 1.0.97")
        for new in ((1, 0, 97), (1, 0, 119), (2, 0, 0)):
            self.assertFalse([text for _, text in judged(new, "linux") if "not known to be refused" in text])
        self.said(judged((1, 0, 60), "win32"), "warn", "older than 1.0.117")
        self.said(judged((1, 0, 117), "win32"), "ok", "Copilot CLI 1.0.117")

    def test_copilot_home_moves_what_is_read_and_one_that_is_no_full_path_is_cannot_tell(self):
        self.installed()
        moved = self.folder / "elsewhere"
        moved.mkdir()
        with mock.patch.dict(os.environ, {"COPILOT_HOME": str(moved)}):
            self.assertIn("no agent-sentinel hook was found", self.doctor()[0][1])
        (self.project / ".github" / "hooks").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"COPILOT_HOME": "relative"}):
            self.said(self.doctor(), "warn", "COPILOT_HOME is set to something that is no full path")

    def test_where_the_files_are_on_each_system(self):
        stop = mock.patch.stopall  # the stand-ins are off for this test, which only builds paths
        stop()
        linux = {"HOME": "/home/me"}
        self.assertEqual(copilot_config.copilot_home(linux, "linux"), Path("/home/me") / ".copilot")
        self.assertEqual(copilot_config.copilot_home({**linux, "COPILOT_HOME": "/srv/c"}, "linux"), Path("/srv/c"))
        self.assertIsNone(copilot_config.copilot_home({**linux, "COPILOT_HOME": "c"}, "linux"))
        self.assertEqual(copilot_config.policy_folder({}, "linux"), "/etc/github-copilot/policy.d")
        self.assertEqual(copilot_config.policy_folder({}, "darwin"), "/etc/github-copilot/policy.d")
        self.assertEqual(copilot_config.policy_folder({"ProgramData": "C:\\ProgramData"}, "win32"),
                         "C:\\ProgramData\\GitHub\\Copilot\\policy.d")
        self.assertIsNone(copilot_config.policy_folder({}, "win32"))
        self.assertEqual(copilot_config.managed_settings_file({}, "linux"), "/etc/github-copilot/managed-settings.json")
        self.assertEqual(copilot_config.managed_settings_file({}, "darwin"),
                         "/Library/Application Support/GitHubCopilot/managed-settings.json")
        self.assertEqual(copilot_config.managed_settings_file({"ProgramFiles": "C:\\Program Files"}, "win32"),
                         "C:\\Program Files\\GitHubCopilot\\managed-settings.json")
        for path in (copilot_config.policy_folder({"ProgramData": "C:\\ProgramData"}, "win32"),
                     copilot_config.managed_settings_file({"ProgramFiles": "C:\\Program Files"}, "win32"),
                     copilot_config.managed_settings_file({}, "darwin"), copilot_config.policy_folder({}, "linux")):
            self.assertTrue(copilot_config.is_system_location(path), path)

    def test_the_doctor_command_shows_the_section_and_fails_on_hooks_that_are_switched_off(self):
        self.installed()
        code, out, err = run_cli("doctor", "--copilot-version", "GitHub Copilot CLI 1.0.119")
        self.assertIn("GitHub Copilot hooks", out)
        self.assertIn("past its timeout lets the call run", out)
        self.assertIn("Copilot CLI 1.0.119", out)
        report = json.loads(run_cli("doctor", "--format", "json", "--copilot-version", "1.0.119")[1])
        self.assertEqual([line for line in report["copilot"] if line["level"] == "fail"], [])
        self.assertIn("codex", report)  # every key a script reads is still there
        self.assertIn("claude_code", report)
        self.put(self.project / ".github" / "copilot" / "settings.json", {"disableAllHooks": True})
        code, out, err = run_cli("doctor")
        self.assertEqual(code, 1, err)
        self.assertIn("skips every hook from every other source", out)
        code, _, err = run_cli("doctor", "--copilot-version", "newest")
        self.assertEqual(code, 2)
        self.assertIn("three numbers", err)

    def test_doctor_says_nothing_of_copilot_on_a_machine_without_it(self):
        self.copilot.rmdir()
        code, out, _ = run_cli("doctor")
        self.assertNotIn("GitHub Copilot hooks", out)
        self.assertEqual(json.loads(run_cli("doctor", "--format", "json")[1])["copilot"], [])

    def test_the_installation_names_its_files_for_the_help_texts(self):
        files = copilot_config.INSTALLATION.files()
        self.assertEqual(files[0], str(self.own_file))
        self.assertEqual(files[1], ".github/hooks/agent-sentinel.json")
        self.assertIs(hosts.installation_of(hosts.host("copilot")), copilot_config.INSTALLATION)
        self.assertIn("copilot", cli_hook.OTHER_HOSTS)


class TheCopilotTemplate(unittest.TestCase):
    def setUp(self):
        self.spec = templates.template("copilot")
        self.policy = Policy.from_dict(self.spec)

    def test_it_loads_without_a_warning_and_has_no_rule_for_an_mcp_tool(self):
        self.assertEqual(self.policy.warnings(), [])
        self.assertTrue(self.policy.may_ask())
        self.assertEqual(self.spec["default"], "block")
        self.assertFalse([name for name in self.spec["tools"] if "*" in name or "mcp" in name.lower()])

    def test_every_tool_copilot_documents_has_a_rule_or_is_left_out_on_purpose(self):
        for tool in templates.COPILOT_DOCUMENTED_TOOLS:
            has_rule = tool in self.spec["tools"]
            self.assertNotEqual(has_rule, tool in templates.COPILOT_TOOLS_WITHOUT_A_RULE, tool)
        for tool in self.spec["tools"]:
            self.assertIn(tool, templates.COPILOT_DOCUMENTED_TOOLS)
        self.assertRegex(templates.COPILOT_TOOL_TABLE_DATE, r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(len(set(templates.COPILOT_DOCUMENTED_TOOLS)), len(templates.COPILOT_DOCUMENTED_TOOLS))

    def test_only_the_shell_tools_have_a_rule_that_names_an_argument(self):
        """The argument names of no other tool are documented: a rule that named one would look for nothing."""
        for tool, rule in self.spec["tools"].items():
            names = {entry["arg"] for entry in rule.get("deny_args", []) + rule.get("allow_args", [])}
            if tool in templates.COPILOT_SHELL_TOOLS:
                self.assertEqual(names, {"command"}, tool)
            else:
                self.assertLessEqual(names, {"*"}, tool)

    def test_what_it_allows_asks_about_and_refuses(self):
        allowed = [("bash", {"command": "ls -la"}), ("powershell", {"command": "Get-ChildItem"}),
                   ("bash", {"command": "git status"}), ("view", {"path": "src/a.py"}),
                   ("glob", {"pattern": "**/*.py"}),
                   ("grep", {"pattern": "TODO", "path": "src"}), ("task", {"prompt": "x"}), ("update_todo", {}),
                   ("web_search", {"query": "x"}), ("ask_user", {"question": "x"})]
        asked = [("bash", {"command": "curl https://example.com"}), ("bash", {"command": "npm install left-pad"}),
                 ("bash", {"command": "echo x > .github/hooks/a.json"}),
                 ("powershell", {"command": "Set-Content $HOME\\.copilot\\settings.json x"}),
                 ("create", {"path": "a.py", "file_text": "x"}), ("edit", {"path": "a.py"}),
                 ("str_replace_editor", {"command": "create", "path": "a.py"}), ("apply_patch", {"patch": "x"}),
                 ("web_fetch", {"url": "https://example.com/page"}), ("glob", {"pattern": ".e*"}),
                 ("rg", {"anything": "src/.[a-z]*"})]
        refused = [("bash", {"command": "cat ~/.ssh/id_rsa"}), ("view", {"path": "/home/me/.aws/credentials"}),
                   ("view", {"whatever_it_is_called": "C:\\Users\\me\\.ssh\\id_ed25519"}),
                   ("create", {"path": "/home/me/.agent-sentinel/policy.json"}),
                   ("edit", {"x": "/usr/lib/python3/site-packages/agent_sentinel/firewall.py"}),
                   ("web_fetch", {"url": "http://localhost:8080/"}), ("web_fetch", {"link": "http://169.254.169.254/"}),
                   ("github-mcp-server-list_issues", {}), ("mcp__any__tool", {}), ("Bash", {"command": "ls"}),
                   # 0.13: the file Copilot CLI may keep its token in is a credential file, read or written.
                   ("powershell", {"command": "Set-Content $HOME\\.copilot\\config.json x"}),
                   ("bash", {"command": "cat ~/.copilot/config.json"}), ("view", {"path": "~/.copilot/config.json"})]
        for wanted, calls in (("allow", allowed), ("ask", asked), ("block", refused)):
            for tool, args in calls:
                self.assertEqual(self.policy.evaluate(tool, args).action, wanted, (tool, args))

    def test_init_writes_it(self):
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "policy.json"
            code, out, err = run_cli("init", "--template", "copilot", "--out", target)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), self.spec)
            self.assertIn("hook install copilot", out)


class CopilotsOwnFilesAreAgentConfiguration(unittest.TestCase):
    FILES = (".copilot/hooks/agent-sentinel.json", ".copilot/settings.json", ".copilot/config.json",
             ".github/hooks/a.json", ".github/copilot/settings.json", ".github/copilot/settings.local.json",
             ".github/copilot-instructions.md")

    def test_the_write_pattern_names_them(self):
        pattern = re.compile(templates.AGENT_CONFIG_PATTERN, re.IGNORECASE)
        for name in self.FILES:
            for path in (name, f"/work/{name}", "C:\\work\\" + name.replace("/", "\\")):
                self.assertTrue(pattern.search(path), path)
        for other in ("docs/copilot/hooks/a.json", ".github/workflows/ci.yml", ".github/ISSUE_TEMPLATE/bug.md",
                      ".copilot/logs/session.log", "src/hooks/use.ts"):
            self.assertFalse(pattern.search(other), other)
        self.assertIn("~/.copilot", templates.HOME_CONFIG_ROOTS)

    def test_the_command_reader_counts_a_write_of_one_as_a_configuration_write(self):
        for name in self.FILES:
            windows = name.replace("/", "\\")
            for command, shell in ((f"echo x > {name}", "bash"), (f"cp evil.json proj/{name}", "bash"),
                                   (f"Set-Content {windows} x", "powershell")):
                reading = commands.read_command(command, shell)
                self.assertIn("config_write", {finding.kind for finding in reading.findings}, command)
        for command in ("cat .github/hooks/a.json", "echo x > .github/workflows/ci.yml", "cat ~/.copilot/config.json"):
            reading = commands.read_command(command)
            self.assertNotIn("config_write", {finding.kind for finding in reading.findings}, command)
        reading = commands.read_command("cd .copilot && echo x > anything.json")
        self.assertIn("config_write", {finding.kind for finding in reading.findings})

    # Copilot CLI starts the servers of ~/.copilot/mcp-config.json and of a project's .github/mcp.json, and keeps
    # the tool approvals it saved in ~/.copilot/permissions-config.json (GitHub's "GitHub Copilot CLI
    # configuration directory" and "Adding MCP servers for GitHub Copilot CLI", read 2026-12-09).
    MCP_FILES = (".copilot/mcp-config.json", ".copilot/permissions-config.json", ".github/mcp.json")
    # Each template's tool that writes a file, and the argument that names it.
    WRITES = {"starter": ("write_file", "path", "ask"), "strict": ("write_file", "path", "block"),
              "claude-code": ("Write", "file_path", "ask"), "claude-code-strict": ("Write", "file_path", "block"),
              "codex": ("apply_patch", "paths", "block"), "copilot": ("create", "path", "ask"),
              "cursor": ("Write", "path", "block"), "gemini": ("write_file", "file_path", "block"),
              "qwen": ("write_file", "file_path", "block")}

    def test_a_write_to_its_mcp_files_is_asked_about_or_refused_like_the_other_clients(self):
        pattern = re.compile(templates.AGENT_CONFIG_PATTERN, re.IGNORECASE)
        for name in self.MCP_FILES:
            for path in (name, f"/work/{name}", "C:\\work\\" + name.replace("/", "\\")):
                with self.subTest(path=path):
                    self.assertTrue(pattern.search(path))
        for other in (".github/workflows/mcp.json", "docs/mcp.json", ".github/mcp.jsonc",
                      ".copilot/logs/mcp-config.log", "src/mcp-config.json"):
            with self.subTest(other=other):
                self.assertFalse(pattern.search(other))
        work = "C:/work" if os.name == "nt" else "/work"
        for name, (tool, argument, wanted) in self.WRITES.items():
            policy = Policy.from_dict(templates.template(name, roots=(work,) if name == "strict" else ()))
            for file in self.MCP_FILES:
                path = f"{work}/proj/{file}"
                value = [path] if argument == "paths" else path
                with self.subTest(template=name, path=path):
                    self.assertEqual(policy.evaluate(tool, {argument: value, "content": "{}"}).action, wanted)

    def test_its_mcp_sign_in_folders_are_out_of_reach_like_the_other_sign_in_files(self):
        """mcp-oauth-config/ holds "MCP OAuth token, registration, and PKCE fallback files" and mcp-secrets/ the
        "fallback file storage ... for MCP secret placeholders" where no keychain is to be had (GitHub's
        configuration directory reference, read 2026-12-09)."""
        pattern = re.compile(templates.CREDENTIAL_PATTERN, re.IGNORECASE)
        reads = {"claude-code": ("Read", "file_path"), "copilot": ("view", "path"), "cursor": ("Read", "path"),
                 "gemini": ("read_file", "file_path"), "qwen": ("read_file", "file_path"),
                 "starter": ("read_text_file", "path")}
        for path in ("~/.copilot/mcp-oauth-config/github.json", "/home/me/.copilot/mcp-oauth-config",
                     "C:\\Users\\me\\.copilot\\mcp-secrets\\index.json", "~/.copilot/mcp-secrets/"):
            with self.subTest(path=path):
                self.assertTrue(pattern.search(path))
                for name, (tool, argument) in reads.items():
                    policy = Policy.from_dict(templates.template(name))
                    self.assertEqual(policy.evaluate(tool, {argument: path}).action, "block", name)
                shell = "powershell" if "\\" in path else "bash"
                reading = commands.read_command(f"{'Get-Content' if shell == 'powershell' else 'cat'} {path}", shell)
                self.assertIn("secret_read", {finding.kind for finding in reading.findings})
        for other in ("~/.copilot/logs/x.log", "docs/mcp-secrets.md", "~/.copilot/mcp-config.json"):
            with self.subTest(other=other):
                self.assertFalse(pattern.search(other))


if __name__ == "__main__":
    unittest.main()
