"""Codex CLI's hook files (codex_config.py): what `hook install codex` writes, `hook uninstall` takes out and
`doctor` reads; the small TOML reader; the codex template.

Every file is in a temporary home, and the system's folder is a stand-in: nothing of a real Codex is read.
"""

import json
import os
import re
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401
from cli_support import IsolatedHomeTest, run_cli

from agent_sentinel import __version__, cli_doctor, codex_config, codex_hooks, commands, templates
from agent_sentinel.cli_common import CommandError
from agent_sentinel.codex_config import CANNOT_TELL, NOT_TRUSTED, OTHER, SWITCHED_OFF, TRUSTED_ON_RECORD, read_toml
from agent_sentinel.launch import shell_words
from agent_sentinel.policy import Policy
from agent_sentinel.wrapping import PythonCheck

WINDOWS_WORDS = ["C:\\Program Files\\Python 3.13\\python.exe", "-I", "-m", "agent_sentinel", "hook", "codex",
                 "--policy", "C:\\Users\\A B\\.agent-sentinel\\policy.json", "--state-dir", "C:\\s\\state"]
POSIX_WORDS = ["/opt/my python/bin/python3", "-I", "-m", "agent_sentinel", "hook", "codex",
               "--policy", "/home/a b/.agent-sentinel/policy.json", "--state-dir", "/home/it's/state"]
OTHERS_HOOK = {"type": "command", "command": "/usr/bin/python3 ~/.codex/hooks/mine.py", "statusMessage": "Mine"}


class CodexHomeTest(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        check = mock.patch("agent_sentinel.cli_hook.this_python", return_value=PythonCheck(True, __version__))
        check.start()
        self.addCleanup(check.stop)
        self.policy = self.write("policy.json", templates.template("codex"))
        self.codex = self.user / ".codex"
        self.codex.mkdir()
        self.hooks_file = self.codex / "hooks.json"
        self.system = self.folder / "system-codex"  # stands in for /etc/codex and %ProgramData%\OpenAI\Codex
        stand_in = mock.patch.object(codex_config, "system_folder", side_effect=lambda *_a, **_k: str(self.system))
        stand_in.start()
        self.addCleanup(stand_in.stop)

    def install(self, *args):
        return run_cli("hook", "install", "codex", "--policy", self.policy, *args)

    def installed(self):
        code, out, err = self.install("--settings", self.hooks_file, "--apply")
        self.assertEqual(code, 0, err)
        return json.loads(self.hooks_file.read_text(encoding="utf-8"))

    def ours(self, document):
        return [(event, handler) for event, groups in document["hooks"].items() for group in groups
                for handler in group["hooks"] if codex_config.is_ours(handler)]

    def trust(self, *events, extra=""):
        """Write a config.toml in which Codex has an approval on record for these events of the user's hooks.json."""
        key = str(self.hooks_file).replace("\\", "\\\\")
        tables = "".join(f'[hooks.state."{key}:{codex_config.event_label(event)}:0:0"]\ntrusted_hash = "sha256:ab"\n\n'
                         for event in events)
        (self.codex / "config.toml").write_text(extra + tables, encoding="utf-8")

    def doctor(self, version=None):
        return codex_config.doctor_lines(version, system=str(self.system))

    def levels(self, lines, level):
        return [text for found, text in lines if found == level]


class TheCommandLineOfAHook(unittest.TestCase):
    def test_on_windows_words_with_blanks_are_in_double_quotes_and_the_rest_are_bare(self):
        self.assertEqual(
            codex_config.shell_line(WINDOWS_WORDS, "win32"),
            '"C:\\Program Files\\Python 3.13\\python.exe" -I -m agent_sentinel hook codex --policy '
            '"C:\\Users\\A B\\.agent-sentinel\\policy.json" --state-dir C:\\s\\state')

    def test_on_windows_what_cmd_reads_as_its_own_is_quoted_and_what_it_cannot_carry_is_refused(self):
        self.assertEqual(codex_config.shell_line(["a&b", "c^d", "(x)", "", "dir\\ with\\"], "win32"),
                         '"a&b" "c^d" "(x)" "" "dir\\ with\\\\"')
        for word in ('C:\\a"b', "C:\\%TEMP%\\p", "a\nb", "a\rb"):
            with self.subTest(word=word), self.assertRaises(CommandError):
                codex_config.shell_line(["python", word], "win32")

    def test_elsewhere_each_word_is_quoted_for_a_posix_shell_and_reads_back_whole(self):
        line = codex_config.shell_line(POSIX_WORDS, "linux")
        self.assertTrue(line.startswith("'/opt/my python/bin/python3' -I -m agent_sentinel hook codex --policy "))
        import shlex

        self.assertEqual(shlex.split(line), POSIX_WORDS)
        self.assertEqual(shlex.split(codex_config.shell_line(["a$b", "c`d`", "e;f", "g\nh", "*"], "linux")),
                         ["a$b", "c`d`", "e;f", "g\nh", "*"])

    def test_the_windows_form_is_written_on_windows_only(self):
        windows = codex_config.hook_entry("PreToolUse", WINDOWS_WORDS, "win32")
        self.assertEqual(windows["commandWindows"], codex_config.shell_line(WINDOWS_WORDS, "win32"))
        self.assertEqual(windows["command"], windows["commandWindows"])
        self.assertNotIn("commandWindows", codex_config.hook_entry("PreToolUse", POSIX_WORDS, "linux"))

    def test_the_entries_block_on_failure_where_a_block_means_something(self):
        for platform, words in (("win32", WINDOWS_WORDS), ("linux", POSIX_WORDS), ("darwin", POSIX_WORDS)):
            groups = codex_config.hook_groups(words, platform=platform)
            self.assertEqual(list(groups), ["SessionStart", "PreToolUse", "PostToolUse"])
            for event, (group,) in groups.items():
                (handler,) = group["hooks"]
                allowed = {"type", "command", "commandWindows", "timeout", "onFailure"}
                self.assertLessEqual(set(handler), allowed)
                self.assertEqual((handler["type"], handler["timeout"]), ("command", 60))
                self.assertEqual(handler.get("onFailure"), "block" if event != "SessionStart" else None)
                self.assertTrue(codex_config.is_ours(handler))
                self.assertEqual(codex_config.entry_problems(event, group, handler, platform), [])
            self.assertNotIn("matcher", groups["PreToolUse"][0])
            self.assertEqual(groups["PostToolUse"][0]["matcher"], "^mcp__.*$")
            self.assertTrue(re.fullmatch(groups["PostToolUse"][0]["matcher"], "mcp__files__read"))
            self.assertNotIn("PermissionRequest", groups)
        self.assertNotIn("matcher", codex_config.hook_groups(POSIX_WORDS, True, "linux")["PostToolUse"][0])

    def test_an_entry_is_ours_only_when_its_command_starts_agent_sentinel_for_codex(self):
        ours = [{"command": codex_config.shell_line(WINDOWS_WORDS, "win32")},
                {"command": "x", "commandWindows": codex_config.shell_line(WINDOWS_WORDS, "win32")},
                {"command": codex_config.shell_line(POSIX_WORDS, "linux")},
                {"command": "agent-sentinel hook codex --policy p.json"},
                {"command": "python3 -m agent_sentinel hook codex --policy p.json"}]
        others = [OTHERS_HOOK, {"command": "echo agent-sentinel hook codex is installed"},
                  {"command": "python3 -m agent_sentinel hook claude-code --policy p.json"}, {"command": 7}, {}, None,
                  "agent-sentinel hook codex", {"command": "agent-sentinel hook codex" + " x" * 20_000 + " 'unclosed"}]
        for handler in ours:
            self.assertTrue(codex_config.is_ours(handler), handler)
        for handler in others[:-1]:
            self.assertFalse(codex_config.is_ours(handler), handler)
        began = time.monotonic()
        codex_config.is_ours(others[-1])
        self.assertLess(time.monotonic() - began, support.time_limit(2))

    def test_what_differs_from_what_install_writes_is_named(self):
        entry = codex_config.hook_entry("PreToolUse", POSIX_WORDS, "linux")

        def judged(event, group, handler):
            return codex_config.entry_problems(event, group, handler, "linux")

        problems = {
            "onFailure": ("warn", judged("PreToolUse", {}, {**entry, "onFailure": "continue"})),
            "async": ("fail", judged("PreToolUse", {}, {**entry, "async": True})),
            "matcher": ("fail", judged("PreToolUse", {"matcher": "Bash"}, entry)),
            "is not scanned": ("fail", judged("PostToolUse", {"matcher": "^never$"}, entry)),
            "\"type\"": ("fail", judged("PostToolUse", {}, {**entry, "type": "prompt"})),
            "does not answer": ("warn", judged("UserPromptSubmit", {}, entry)),
            "no time to answer": ("fail", judged("PreToolUse", {}, {**entry, "timeout": 0})),
            "writes 60": ("warn", judged("PreToolUse", {}, {**entry, "timeout": 5})),
            "no \"timeout\"": ("warn", judged("PreToolUse", {}, {k: v for k, v in entry.items() if k != "timeout"})),
            "\"statusMessage\", a field": ("warn", judged("PreToolUse", {}, {**entry, "statusMessage": "x"})),
            "\"if\", a field": ("warn", judged("PreToolUse", {"if": "x"}, entry)),
        }
        for word, (level, found) in problems.items():
            self.assertEqual([each[0] for each in found], [level], word)
            self.assertIn(word, found[0][1])
        without = {key: value for key, value in entry.items() if key != "onFailure"}
        self.assertEqual(judged("SessionStart", {}, without), [])
        self.assertEqual(judged("PreToolUse", {"matcher": "*"}, entry), [])
        self.assertEqual(judged("PostToolUse", {"matcher": "*"}, entry), [])
        self.assertEqual(judged("PostToolUse", {"matcher": codex_config.RESULTS_MATCHER}, entry), [])

    def test_a_command_line_is_held_whole_against_the_one_install_writes(self):
        """An entry that starts the hook and then throws its answer away, or whose line for this system runs
        something else, is not healthy because another of its lines starts the hook."""
        for platform, words in (("win32", WINDOWS_WORDS), ("linux", POSIX_WORDS)):
            entry = codex_config.hook_entry("PreToolUse", words, platform)
            line = entry["command"]
            self.assertEqual(codex_config.line_words(line, platform), words)

            def levels(platform=platform, **changes):
                return [level for level, _ in codex_config.entry_problems("PreToolUse", {}, {**entry, **changes},
                                                                          platform)]

            for tail in (" >NUL 2>&1 & exit 0", " >/dev/null; exit 0", " || true", " | cat", "; exit 0", " & exit 0"):
                with self.subTest(platform=platform, tail=tail):
                    self.assertIsNone(codex_config.line_words(line + tail, platform))
                    self.assertTrue(codex_config.is_ours({"command": line + tail}))  # still found, and judged
                    self.assertIn("fail", levels(command=line + tail, commandWindows=line + tail))
            # On Windows Codex runs "commandWindows", which is still the hook's: the other line is a warning.
            self.assertIn("fail" if platform == "linux" else "warn", levels(command="exit 0"))
        windows = codex_config.hook_entry("PreToolUse", WINDOWS_WORDS, "win32")
        found = codex_config.entry_problems("PreToolUse", {}, {**windows, "commandWindows": "exit 0"}, "win32")
        self.assertEqual([level for level, _ in found], ["fail"])
        self.assertIn("the line Codex runs on this system", found[0][1])
        # The same entry where Codex reads "command": the other system's line is a warning.
        posix = codex_config.hook_entry("PreToolUse", POSIX_WORDS, "linux")
        found = codex_config.entry_problems("PreToolUse", {}, {**posix, "commandWindows": "exit 0"}, "linux")
        self.assertEqual([level for level, _ in found], ["warn"])
        found = codex_config.entry_problems("PreToolUse", {}, {**windows, "command": "exit 0"}, "win32")
        self.assertEqual([level for level, _ in found], ["warn"])
        # A word that ends with a backslash is written doubled, and read back as it was.
        ending = [*WINDOWS_WORDS[:-1], "C:\\s x\\state\\"]
        self.assertEqual(codex_config.line_words(codex_config.shell_line(ending, "win32"), "win32"), ending)

    def test_words_install_does_not_write_are_a_warning(self):
        by_name = ["python3", *POSIX_WORDS[1:]]
        script = ["agent-sentinel", *POSIX_WORDS[4:]]
        more = [*POSIX_WORDS, "--monitor"]
        for words, said in ((by_name, "by name"), (script, "another way"), (more, "--monitor")):
            entry = codex_config.hook_entry("PreToolUse", words, "linux")
            found = codex_config.entry_problems("PreToolUse", {}, entry, "linux")
            self.assertEqual([level for level, _ in found], ["warn"], words)
            self.assertIn(said, found[0][1])


class Installing(CodexHomeTest):
    def test_without_a_file_it_prints_the_hooks_and_writes_nothing(self):
        code, out, err = self.install()
        self.assertEqual(code, 0, err)
        snippet = json.loads(out[out.index("{"):out.index("\nWhich file:")])
        self.assertEqual(list(snippet["hooks"]), ["SessionStart", "PreToolUse", "PostToolUse"])
        self.assertFalse(self.hooks_file.exists())
        self.assertIn("not run against Codex", out)
        self.assertIn("approve the entries with /hooks", out)
        self.assertIn("0.173.0", out)

    def test_the_entry_runs_this_python_with_full_paths(self):
        document = self.installed()
        self.assertEqual(set(document), {"hooks"})  # Codex refuses a hooks.json with a key it does not know
        handler = document["hooks"]["PreToolUse"][0]["hooks"][0]
        words = shell_words(handler["command"])
        self.assertEqual(words[0], os.path.abspath(sys.executable))
        self.assertEqual(words[1:6], ["-I", "-m", "agent_sentinel", "hook", "codex"])
        self.assertEqual(words[words.index("--policy") + 1], str(self.policy))
        self.assertEqual(words[words.index("--audit") + 1], str(self.home / "audit.jsonl"))
        self.assertEqual("commandWindows" in handler, sys.platform == "win32")

    def test_it_shows_the_change_first_and_writes_only_with_apply(self):
        code, out, err = self.install("--settings", self.hooks_file)
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        self.assertFalse(self.hooks_file.exists())

    def test_another_programs_entries_and_the_rest_of_the_file_are_kept(self):
        before = {"description": "My hooks.", "hooks": {
            "PreToolUse": [{"matcher": "Bash", "hooks": [OTHERS_HOOK]}],
            "Stop": [{"hooks": [OTHERS_HOOK]}]}}
        self.hooks_file.write_text(json.dumps(before, indent=4), encoding="utf-8")
        original = self.hooks_file.read_bytes()
        document = self.installed()
        self.assertEqual(document["description"], "My hooks.")
        self.assertEqual(document["hooks"]["Stop"], before["hooks"]["Stop"])
        self.assertEqual(document["hooks"]["PreToolUse"][0], before["hooks"]["PreToolUse"][0])
        self.assertEqual(len(self.ours(document)), 3)
        backups = [path for path in self.codex.iterdir() if path.name.endswith(".bak")]
        self.assertEqual([path.read_bytes() for path in backups], [original])

    def test_installing_twice_changes_nothing_the_second_time(self):
        self.installed()
        first = self.hooks_file.read_bytes()
        code, out, err = self.install("--settings", self.hooks_file, "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing to change", out)
        self.assertEqual(self.hooks_file.read_bytes(), first)

    def test_installing_with_other_options_replaces_our_entries_and_adds_none(self):
        self.installed()
        code, _, err = self.install("--settings", self.hooks_file, "--apply", "--scan-all-results", "--no-log-args")
        self.assertEqual(code, 0, err)
        document = json.loads(self.hooks_file.read_text(encoding="utf-8"))
        self.assertEqual(len(self.ours(document)), 3)
        self.assertNotIn("matcher", document["hooks"]["PostToolUse"][0])
        self.assertIn("--no-log-args", document["hooks"]["PreToolUse"][0]["hooks"][0]["command"])

    def test_a_damaged_file_is_refused_and_left_as_it_is(self):
        for text in ('{"hooks": ', '{"hooks": []}', '{"hooks": {"PreToolUse": {}}}', "[]", '{"a": 1, "a": 2}'):
            with self.subTest(text=text):
                self.hooks_file.write_text(text, encoding="utf-8")
                code, out, err = self.install("--settings", self.hooks_file, "--apply")
                self.assertEqual(code, 2, out)
                self.assertEqual(self.hooks_file.read_text(encoding="utf-8"), text)

    def test_what_makes_no_sense_for_codex_is_refused(self):
        for words in (["--scan-subagent-reports"], ["--apply"], ["--out", "x.json"], ["--managed"],
                      ["--managed", "--out", "x.json", "--settings", self.hooks_file],
                      ["--settings", self.folder / "missing" / "hooks.json", "--apply"]):
            with self.subTest(words=words):
                code, out, err = self.install(*words)
                self.assertEqual(code, 2, out)
                self.assertTrue(err.strip())

    def test_the_systems_folder_is_never_written_to(self):
        for path in ("/etc/codex/hooks.json", "C:\\ProgramData\\OpenAI\\Codex\\hooks.json",
                     "c:/programdata/openai/codex/hooks.json"):
            self.assertTrue(codex_config.is_system_location(path), path)
            for words in (["--settings", path, "--apply"], ["--managed", "--out", path]):
                code, out, err = self.install(*words)
                self.assertEqual(code, 2, out)
                self.assertIn("system", err)
        self.assertFalse(codex_config.is_system_location(str(self.hooks_file)))
        self.assertFalse(codex_config.is_system_location("/home/me/etc/codex-notes/hooks.json"))

    def test_managed_writes_a_new_file_for_an_administrator_and_never_over_one(self):
        target = self.folder / "for-admin.json"
        code, out, err = self.install("--managed", "--out", target)
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.ours(json.loads(target.read_text(encoding="utf-8")))), 3)
        self.assertIn("/etc/codex/hooks.json", out)
        self.assertIn("%ProgramData%\\OpenAI\\Codex\\hooks.json", out)
        code, _, err = self.install("--managed", "--out", target)
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)

    def test_a_policy_that_asks_or_names_sources_is_warned_about(self):
        spec = templates.template("codex")
        spec["tools"]["mcp__a__b"] = {"action": "ask", "sources": ["user"]}
        self.policy.write_text(json.dumps(spec), encoding="utf-8")
        _, out, _ = self.install()
        self.assertIn("Codex cannot ask a person from a hook", out)
        self.assertIn("\"sources\"", out)

    def test_a_project_file_warns_when_the_policy_is_in_the_project(self):
        project_hooks = self.project / ".codex" / "hooks.json"
        project_hooks.parent.mkdir()
        policy = self.project / "policy.json"
        policy.write_text(json.dumps(templates.template("codex")), encoding="utf-8")
        _, out, _ = run_cli("hook", "install", "codex", "--policy", policy, "--settings", project_hooks)
        self.assertIn("inside the project folder", out)


class Uninstalling(CodexHomeTest):
    def test_only_our_entries_go_and_the_rest_stays(self):
        before = {"description": "Mine.", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [OTHERS_HOOK]}]}}
        self.hooks_file.write_text(json.dumps(before, indent=2), encoding="utf-8")
        self.installed()
        code, out, err = run_cli("hook", "uninstall", "codex", "--settings", self.hooks_file)
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        self.assertEqual(len(self.ours(json.loads(self.hooks_file.read_text(encoding="utf-8")))), 3)
        code, out, err = run_cli("hook", "uninstall", "codex", "--settings", self.hooks_file, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(self.hooks_file.read_text(encoding="utf-8")), before)
        code, out, _ = run_cli("hook", "uninstall", "codex", "--settings", self.hooks_file, "--apply")
        self.assertIn("Nothing to change", out)

    def test_a_missing_or_damaged_file_is_an_error(self):
        code, _, err = run_cli("hook", "uninstall", "codex", "--settings", self.hooks_file, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("no file", err)
        self.hooks_file.write_text("{", encoding="utf-8")
        code, _, _ = run_cli("hook", "uninstall", "codex", "--settings", self.hooks_file, "--apply")
        self.assertEqual(code, 2)

    def test_claude_codes_hooks_can_be_taken_out_the_same_way(self):
        settings = self.user / ".claude" / "settings.json"
        settings.parent.mkdir()
        other = {"type": "command", "command": "my-linter"}
        before = {"model": "x", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [other]}]}}
        settings.write_text(json.dumps(before, indent=2), encoding="utf-8")
        code, _, err = run_cli("hook", "install", "claude-code", "--policy", self.policy, "--settings", settings,
                               "--apply")
        self.assertEqual(code, 0, err)
        self.assertGreater(len(json.loads(settings.read_text(encoding="utf-8"))["hooks"]), 1)
        code, out, err = run_cli("hook", "uninstall", "claude-code", "--settings", settings)
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was changed", out)
        code, out, err = run_cli("hook", "uninstall", "claude-code", "--settings", settings, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(settings.read_text(encoding="utf-8")), before)
        code, out, _ = run_cli("hook", "uninstall", "claude-code", "--settings", settings, "--apply")
        self.assertIn("Nothing to change", out)


class TheTomlReader(unittest.TestCase):
    SAMPLES = [
        "", "# only a comment", "a = true\nb = false # why\n", "[features]\nhooks = false\n",
        'model = "gpt"\n[features]\nhooks = true\ncodex_hooks = false\n',
        '[hooks.state."C:\\\\Users\\\\me\\\\.codex\\\\hooks.json:pre_tool_use:0:0"]\n'
        'trusted_hash = "abc"\nenabled = true\n',
        "[hooks.state.'C:\\Users\\me\\.codex\\hooks.json:pre_tool_use:0:0']\ntrusted_hash = 'abc'\n",
        '[hooks.state]\n"/h/.codex/hooks.json:pre_tool_use:0:0" = { trusted_hash = "x", enabled = false }\n',
        'hooks.state."/h/hooks.json:session_start:0:0".trusted_hash = "x"\n',
        '[[hooks.PreToolUse]]\nmatcher = "^Bash$"\n[[hooks.PreToolUse.hooks]]\ntype = "command"\n'
        "command = '/usr/bin/python3 \"$(git rev-parse --show-toplevel)/.codex/hooks/p.py\"'\ntimeout = 30\n",
        'a = [ "x", "y",\n  "z", # last\n]\nb = { c = [ { d = true } ] }\n',
        'a = "tab\\there \\u00e9 \\"quoted\\""\n', "[a]\n[a.b]\nc = true\n[d]\ne = false\n",
        "[a.b]\nc = true\n[a]\nd = true\n", ' key   =   "v"   \n\t[ t ]\n  k = true\n',
    ]

    def comparable(self, value):
        if isinstance(value, dict):
            return {key: self.comparable(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.comparable(item) for item in value]
        return value if isinstance(value, (str, bool)) else "<other>"

    def test_it_reads_what_doctor_asks_about(self):
        self.assertEqual(read_toml("[features]\nhooks = false\n"), {"features": {"hooks": False}})
        tables = read_toml(self.SAMPLES[5])
        self.assertEqual(tables["hooks"]["state"], {
            "C:\\Users\\me\\.codex\\hooks.json:pre_tool_use:0:0": {"trusted_hash": "abc", "enabled": True}})
        self.assertEqual(read_toml(self.SAMPLES[6])["hooks"]["state"],
                         {"C:\\Users\\me\\.codex\\hooks.json:pre_tool_use:0:0": {"trusted_hash": "abc"}})
        self.assertIs(read_toml("n = 5\nd = 1979-05-27T07:32:00Z\nt = '''\nlong\n'''\nx = true")["n"], OTHER)
        self.assertEqual(read_toml('t = """\nhooks = false\n[features]\n"""\nx = true'), {"t": OTHER, "x": True})

    @unittest.skipIf(sys.version_info < (3, 11), "Python 3.10 has no tomllib to compare with")
    def test_it_agrees_with_pythons_own_reader_on_texts_and_booleans(self):
        import tomllib

        more = ["n = 1_000\nf = -1.5e3\nd = 1979-05-27\nb = true\ns = 'x'", 'a = [1, 2, [3, "x"]]\nb = {c = 1}\n']
        for text in self.SAMPLES + more:
            with self.subTest(text=text):
                self.assertEqual(self.comparable(read_toml(text)), self.comparable(tomllib.loads(text)))
        # A text of several lines is passed over whole, and what follows it is read as Python reads it.
        for text in ('a = """one\ntwo"""\nb = true', "a = '''x'' y'''\nb = true", 'a = """x\\""""\nb = false'):
            with self.subTest(text=text):
                self.assertEqual(read_toml(text), {"a": OTHER, "b": tomllib.loads(text)["b"]})

    def test_what_it_cannot_read_with_certainty_is_unreadable_and_never_half_read(self):
        unreadable = ["a = true\na = false", "[a]\nb = true\n[a]\nc = true", "a = true b = false", "a", "= true",
                      'a = "unclosed', "a = 'unclosed", 'a = """never closed', "a = [true, false", "a = {b = true",
                      "[a", "[a]]", "[[a]", "a = tru", "a = yes", 'a = "bad \\q escape"', 'a = "\\uZZZZ"',
                      "[a]\nb = true\n[a.b]\nc = true", "a = {b = true}\n[a.c]\nd = true",
                      "a = [true]\n[[a]]\nb = true",
                      "a = true\n[a]\nb = false", "a.b = true\na = false", '"a\nb" = true', "a = [true false]",
                      "a = " + "[" * 40 + "]" * 40, "x" * (codex_config.MAX_TOML_BYTES + 1),
                      ".".join("a" * 1 for _ in range(40)) + " = true", "a = {b = true c = false}", "[]", "a = \x00"]
        for text in unreadable:
            with self.subTest(text=text[:60]), self.assertRaises(codex_config.TomlUnreadable):
                read_toml(text)

    def test_hostile_text_is_read_quickly(self):
        texts = ['a = "' + "\\\\" * 100_000 + '"', "a = [" + "true," * 40_000 + "]",
                 "\n".join(f"k{n} = true" for n in range(10_000)), "#" * 1_000_000, "[" * 1_000_000,
                 'a = """' + '\\"' * 100_000, "a = '''" + "''" * 100_000, " " * 250_000 + "x",
                 "\n".join(f"[t{n}]" for n in range(10_000)), "a." * 100_000 + "b = true"]
        began = time.monotonic()
        for text in texts:
            try:
                read_toml(text)
            except codex_config.TomlUnreadable:
                pass
        self.assertLess(time.monotonic() - began, support.time_limit(5))

    def test_a_file_that_is_missing_reads_as_empty_and_one_that_cannot_be_read_says_why(self):
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(codex_config.read_toml_file(Path(folder) / "none.toml"), ({}, None))
            for name, data in (("bad.toml", b"a = "), ("utf16.toml", "a = true".encode("utf-16")),
                               ("big.toml", b"#" * (codex_config.MAX_TOML_BYTES + 1))):
                path = Path(folder) / name
                path.write_bytes(data)
                tables, why = codex_config.read_toml_file(path)
                self.assertIsNone(tables, name)
                self.assertTrue(why)
            path.write_bytes(b"\xef\xbb\xbf[features]\r\nhooks = false\r\n")
            self.assertEqual(codex_config.read_toml_file(path), ({"features": {"hooks": False}}, None))


class WhatTheConfigurationProves(unittest.TestCase):
    FILE = "C:\\Users\\me\\.codex\\hooks.json"

    def state(self, text, file=FILE, event="PreToolUse", group=0, handler=0):
        return codex_config.trust_state(read_toml(text), file, event, group, handler)

    def test_an_entry_with_a_hash_has_an_approval_on_record(self):
        for text in TheTomlReader.SAMPLES[5:7]:
            self.assertEqual(self.state(text), TRUSTED_ON_RECORD)
        self.assertEqual(self.state(TheTomlReader.SAMPLES[5], file="c:/users/ME/.codex/hooks.json"), TRUSTED_ON_RECORD)
        self.assertEqual(self.state(TheTomlReader.SAMPLES[5], file="\\\\?\\" + self.FILE), TRUSTED_ON_RECORD)

    def test_no_entry_no_hash_or_another_entrys_hash_is_not_trusted(self):
        self.assertEqual(self.state(""), NOT_TRUSTED)
        self.assertEqual(self.state("[hooks.state]\n"), NOT_TRUSTED)
        text = TheTomlReader.SAMPLES[5]
        self.assertEqual(self.state(text, event="PostToolUse"), NOT_TRUSTED)
        self.assertEqual(self.state(text, group=1), NOT_TRUSTED)
        self.assertEqual(self.state(text, handler=1), NOT_TRUSTED)
        self.assertEqual(self.state(text, file="C:\\other\\hooks.json"), NOT_TRUSTED)
        self.assertEqual(self.state(text.replace('trusted_hash = "abc"', 'trusted_hash = ""')), NOT_TRUSTED)
        self.assertEqual(self.state("[hooks.state.'/h/hooks.json:pre_tool_use:0:0']\nenabled = true",
                                    file="/h/hooks.json"), NOT_TRUSTED)
        self.assertEqual(self.state("[hooks.state.'/H/hooks.json:pre_tool_use:0:0']\ntrusted_hash = 'x'",
                                    file="/h/hooks.json"), NOT_TRUSTED)  # case counts where there is no drive

    def test_an_entry_switched_off_is_switched_off_whatever_its_hash(self):
        self.assertEqual(self.state(TheTomlReader.SAMPLES[7], file="/h/.codex/hooks.json"), SWITCHED_OFF)

    def test_a_state_of_another_shape_is_cannot_tell_and_never_trusted(self):
        key = "'/h/hooks.json:pre_tool_use:0:0'"
        for text in (f"[hooks.state]\n{key} = true", f"[hooks.state.{key}]\ntrusted_hash = 5",
                     f"[hooks.state.{key}]\ntrusted_hash = 'x'\nenabled = 'no'", "[hooks]\nstate = 'x'", "hooks = 1",
                     f"[hooks.state.{key}]\ntrusted_hash = 'x'\n[hooks.state.'/h\\hooks.json:pre_tool_use:0:0']\n"):
            with self.subTest(text=text):
                self.assertEqual(self.state(text, file="/h/hooks.json"), CANNOT_TELL)
        self.assertEqual(codex_config.trust_state(None, "/h/hooks.json", "PreToolUse", 0, 0), CANNOT_TELL)

    def test_the_switches(self):
        self.assertIsNone(codex_config.feature_switch({}))
        self.assertIs(codex_config.feature_switch(read_toml("[features]\nhooks = false")), False)
        self.assertIs(codex_config.feature_switch(read_toml("[features]\ncodex_hooks = false")), False)
        self.assertIs(codex_config.feature_switch(read_toml("[features]\nhooks = true\ncodex_hooks = false")), False)
        self.assertIs(codex_config.feature_switch(read_toml("[features]\nhooks = true")), True)
        for unsure in (None, read_toml("features = 1"), read_toml("[features]\nhooks = 'false'")):
            self.assertEqual(codex_config.feature_switch(unsure), CANNOT_TELL)
        self.assertIs(codex_config.managed_only({}), False)
        self.assertIs(codex_config.managed_only(read_toml("allow_managed_hooks_only = true")), True)
        self.assertIs(codex_config.managed_only(read_toml("[hooks]\nallow_managed_hooks_only = true")), True)
        self.assertIs(codex_config.managed_only(read_toml("allow_managed_hooks_only = false")), False)
        self.assertEqual(codex_config.managed_only(read_toml("allow_managed_hooks_only = 'yes'")), CANNOT_TELL)
        self.assertEqual(codex_config.managed_only(None), CANNOT_TELL)

    def test_the_event_labels_are_codexs(self):
        self.assertEqual([codex_config.event_label(event) for event in codex_hooks.EVENTS],
                         ["pre_tool_use", "permission_request", "post_tool_use", "session_start"])


class WhatDoctorSays(CodexHomeTest):
    def test_our_hook_on_an_event_it_lets_pass_is_a_warning(self):
        document = self.installed()
        document["hooks"]["Stop"] = document["hooks"]["PreToolUse"]
        self.hooks_file.write_text(json.dumps(document), encoding="utf-8")
        said = [text for text in self.levels(self.doctor(), "warn") if "which it does not judge" in text]
        self.assertEqual(len(said), 1)
        self.assertIn("runs agent-sentinel's hook on Stop", said[0])

    def test_nothing_where_codex_has_not_been_used(self):
        self.codex.rmdir()
        self.assertEqual(self.doctor(), [])
        self.assertEqual(cli_doctor.codex_lines(None), [])

    def test_codex_without_our_hooks_is_told_how_to_install_them(self):
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail") + self.levels(lines, "warn"), [])
        self.assertIn("hook install codex", lines[0][1])

    def test_installed_but_not_approved_is_a_failure_that_names_the_cure(self):
        self.installed()
        fails = self.levels(self.doctor(), "fail")
        self.assertEqual(len(fails), 1)
        self.assertIn("installed but not trusted", fails[0])
        self.assertIn("approve it with /hooks", fails[0])
        self.trust("PreToolUse")  # the other two are still not approved
        fails = self.levels(self.doctor(), "fail")
        self.assertIn("SessionStart, PostToolUse", fails[0])

    def test_an_approval_on_record_is_reported_for_what_it_proves_and_no_more(self):
        self.installed()
        self.trust(*codex_config.INSTALLED_EVENTS)
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        # A warning, not information: an entry changed after its approval looks the same from here.
        self.assertFalse([text for text in self.levels(lines, "info") if "approval is on record" in text])
        said = [text for text in self.levels(lines, "warn") if "approval is on record" in text]
        self.assertEqual(len(said), 1)
        self.assertIn("doctor cannot tell whether it is for this entry", said[0])
        self.assertIn("does not compute Codex's hash", said[0])
        self.assertFalse([text for _, text in lines if re.search(r"\bis trusted\b", text)])

    def test_a_configuration_that_cannot_be_read_is_cannot_tell_and_counts_against(self):
        self.installed()
        for text in ("[features\n", 'a = "unclosed', "a = true\na = true"):
            (self.codex / "config.toml").write_text(text, encoding="utf-8")
            lines = self.doctor()
            failures = " ".join(self.levels(lines, "fail"))
            self.assertIn("config.toml cannot be read", failures)
            self.assertIn("cannot tell whether Codex trusts it", failures)
            self.assertFalse([text for _, text in lines if "approval is on record" in text])

    def test_the_users_switches_are_failures(self):
        self.installed()
        self.trust(*codex_config.INSTALLED_EVENTS, extra="[features]\nhooks = false\n\n")
        self.assertIn("[features] hooks = false", " ".join(self.levels(self.doctor(), "fail")))
        self.trust(*codex_config.INSTALLED_EVENTS, extra="[features]\ncodex_hooks = false\n\n")
        self.assertIn("[features] hooks = false", " ".join(self.levels(self.doctor(), "fail")))
        key = str(self.hooks_file).replace("\\", "\\\\")
        (self.codex / "config.toml").write_text(
            f'[hooks.state."{key}:pre_tool_use:0:0"]\ntrusted_hash = "x"\nenabled = false\n', encoding="utf-8")
        self.assertIn("switched off (PreToolUse)", " ".join(self.levels(self.doctor(), "fail")))

    def test_an_administrators_switches_are_read_from_the_systems_folder(self):
        self.installed()
        self.trust(*codex_config.INSTALLED_EVENTS)
        self.system.mkdir()
        requirements = self.system / "requirements.toml"
        requirements.write_text("[features]\nhooks = false\n", encoding="utf-8")
        self.assertIn("administrator switched every hook off", " ".join(self.levels(self.doctor(), "fail")))
        requirements.write_text("allow_managed_hooks_only = true\n", encoding="utf-8")
        self.assertIn("allow_managed_hooks_only", " ".join(self.levels(self.doctor(), "fail")))
        requirements.write_text("[features]\nhooks = true\n", encoding="utf-8")
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.assertIn("pinned on", " ".join(self.levels(lines, "ok")))
        for text in ("[features\n", "[features]\nhooks = 1\n", "allow_managed_hooks_only = 'yes'\n"):
            requirements.write_text(text, encoding="utf-8")
            failures = " ".join(self.levels(self.doctor(), "fail"))
            self.assertTrue("requirements.toml cannot be read" in failures or "is not what doctor can read" in failures,
                            (text, failures))

    def test_a_profile_that_switches_hooks_off_may_switch_them_off(self):
        """Not confirmed for Codex: a failure for the profile the file selects, a warning for any other."""
        self.installed()
        off = "[profiles.p.features]\nhooks = false\n\n"
        self.trust(*codex_config.INSTALLED_EVENTS, extra=off)
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        said = [text for text in self.levels(lines, "warn") if "[profiles.p.features]" in text]
        self.assertEqual(len(said), 1)
        self.assertIn("may switch the hooks off", said[0])
        self.assertIn("not confirmed", said[0])
        for selected in ('profile = "p"\n' + off, 'profile = "p"\n[profiles.p]\nfeatures = { codex_hooks = false }\n\n',
                         'profile = "p"\n[profiles.p.features]\nhooks = "no"\n\n', "profile = 7\n" + off,
                         "profiles = 3\n"):
            self.trust(*codex_config.INSTALLED_EVENTS, extra=selected)
            failures = " ".join(self.levels(self.doctor(), "fail"))
            self.assertTrue("selects the profile p" in failures or "cannot tell whether a profile" in failures,
                            (selected, failures))
        other = 'profile = "q"\n' + off + "[profiles.q.features]\nx = true\n\n"
        self.trust(*codex_config.INSTALLED_EVENTS, extra=other)
        self.assertEqual(self.levels(self.doctor(), "fail"), [])
        self.assertEqual(codex_config.profile_switches(read_toml('profile = "p"\n' + off)), ("p", ["p"], []))
        self.assertEqual(codex_config.profile_switches({}), (None, [], []))

    def test_hooks_in_the_systems_file_are_managed_and_need_no_approval(self):
        self.system.mkdir()
        code, _, err = self.install("--managed", "--out", self.folder / "out.json")
        self.assertEqual(code, 0, err)
        (self.system / "hooks.json").write_bytes((self.folder / "out.json").read_bytes())
        (self.system / "requirements.toml").write_text("allow_managed_hooks_only = true\n", encoding="utf-8")
        lines = self.doctor()
        self.assertEqual(self.levels(lines, "fail"), [])
        self.assertIn("managed", " ".join(self.levels(lines, "ok")))

    def test_an_entry_that_differs_from_what_install_writes_is_named(self):
        document = self.installed()
        del document["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"]
        self.hooks_file.write_text(json.dumps(document), encoding="utf-8")
        self.trust(*codex_config.INSTALLED_EVENTS)
        said = [text for text in self.levels(self.doctor(), "warn") if "lets the call run" in text]
        self.assertEqual(len(said), 1)
        self.assertIn("hook install codex", said[0])
        del document["hooks"]["PreToolUse"]
        self.hooks_file.write_text(json.dumps(document), encoding="utf-8")
        self.assertIn("no tool call is checked", " ".join(self.levels(self.doctor(), "fail")))

    def test_a_disabled_entry_is_not_reported_as_healthy(self):
        """What the review found: each of these left doctor without a failure."""
        written = self.installed()
        self.trust(*codex_config.INSTALLED_EVENTS)
        self.assertEqual(self.levels(self.doctor(), "fail"), [])  # as installed: healthy

        def changed(change):
            document = json.loads(json.dumps(written))
            change(document["hooks"])
            self.hooks_file.write_text(json.dumps(document), encoding="utf-8")
            return " ".join(self.levels(self.doctor(), "fail"))

        def every_handler(hooks, change):
            for groups in hooks.values():
                change(groups[0]["hooks"][0])

        runs = "commandWindows" if sys.platform == "win32" else "command"
        replaced = changed(lambda hooks: every_handler(hooks, lambda handler: handler.update({runs: "exit 0"})))
        if sys.platform == "win32":
            self.assertIn("is not the command line", replaced)  # "command" still shows whose entry it is
        else:
            # Off Windows an entry has one command line. With another line in its place nothing shows that the
            # entry was agent-sentinel's, so doctor says what it says where the hooks were never installed.
            self.assertEqual(replaced, "")
            self.assertIn("no agent-sentinel hook was found", " ".join(text for _, text in self.doctor()))
        self.assertIn("is not the command line", changed(lambda hooks: every_handler(
            hooks, lambda handler: handler.update({runs: handler[runs] + " >NUL 2>&1 & exit 0"}))))
        self.assertIn("is not scanned", changed(lambda hooks: hooks["PostToolUse"][0].update(matcher="^never$")))
        self.assertIn("no time to answer", changed(lambda hooks: hooks["PreToolUse"][0]["hooks"][0].update(timeout=0)))
        code, out, _ = run_cli("doctor")
        self.assertEqual(code, 1)
        self.assertIn("Install the hooks again: agent-sentinel hook install codex", out)
        self.hooks_file.write_text(json.dumps(written), encoding="utf-8")
        self.assertEqual(run_cli("doctor")[0], 0)  # a healthy installation still ends with 0

    def test_a_hooks_file_that_cannot_be_read_is_a_warning(self):
        self.hooks_file.write_text("{", encoding="utf-8")
        warnings = self.levels(self.doctor(), "warn")
        self.assertIn("cannot be read with certainty", warnings[0])
        self.assertIn("no agent-sentinel hook was found", warnings[1])

    def test_the_version_is_judged_when_it_is_given_and_asked_for_when_not(self):
        self.installed()
        self.trust(*codex_config.INSTALLED_EVENTS)
        self.assertIn("--codex-version", " ".join(self.levels(self.doctor(), "info")))
        self.assertIn("0.172.0 is older than 0.173.0", " ".join(self.levels(self.doctor((0, 172, 0)), "warn")))
        self.assertIn("blocks the call", " ".join(self.levels(self.doctor((0, 173, 0)), "ok")))
        self.assertIn("not in Codex's documentation", " ".join(self.levels(self.doctor((1, 0, 0)), "ok")))
        self.assertIn("may not run at all", " ".join(self.levels(self.doctor((0, 123, 9)), "fail")))
        self.assertIn("keeps no approval", " ".join(self.levels(self.doctor((0, 128, 0)), "info")))

    def test_codex_home_moves_what_is_read_and_one_that_is_no_full_path_is_cannot_tell(self):
        self.installed()
        moved = self.folder / "moved"
        moved.mkdir()
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(moved)}):
            self.assertEqual(codex_config.codex_home(), moved)
            self.assertIn("no agent-sentinel hook was found", self.doctor()[0][1])
        with mock.patch.dict(os.environ, {"CODEX_HOME": "relative/folder"}):
            self.assertIsNone(codex_config.codex_home())
            (self.project / ".codex").mkdir()
            self.assertIn("CODEX_HOME", self.levels(self.doctor(), "warn")[0])

    def test_where_the_files_are_on_each_system(self):
        self.assertEqual(codex_config.codex_home({"HOME": "/home/me"}, "linux"), Path("/home/me/.codex"))
        self.assertEqual(codex_config.codex_home({"CODEX_HOME": "/srv/codex", "HOME": "/home/me"}, "linux"),
                         Path("/srv/codex"))
        self.assertIsNone(codex_config.codex_home({}, "linux"))
        real = mock.patch.stopall  # the stand-in of setUp is in the way of the next three
        real()
        self.assertEqual(codex_config.system_folder({}, "linux"), "/etc/codex")
        self.assertEqual(codex_config.system_folder({}, "darwin"), "/etc/codex")
        self.assertEqual(codex_config.system_folder({"ProgramData": "C:\\ProgramData"}, "win32"),
                         "C:\\ProgramData\\OpenAI\\Codex")
        self.assertIsNone(codex_config.system_folder({}, "win32"))

    def test_the_doctor_command_shows_the_section_and_fails_on_a_hook_codex_skips(self):
        self.installed()
        code, out, err = run_cli("doctor", "--codex-version", "codex-cli 0.172.0")
        self.assertEqual(code, 1, err)
        self.assertIn("Codex CLI hooks", out)
        self.assertIn("installed but not trusted", out)
        self.assertIn("0.172.0 is older", out)
        self.trust(*codex_config.INSTALLED_EVENTS)
        code, out, err = run_cli("doctor", "--format", "json", "--codex-version", "0.173.0")
        report = json.loads(out)
        self.assertEqual([line for line in report["codex"] if line["level"] == "fail"], [])
        self.assertIn("claude_code", report)  # every key a script reads is still there
        code, _, err = run_cli("doctor", "--codex-version", "newest")
        self.assertEqual(code, 2)
        self.assertIn("three numbers", err)

    def test_each_fail_and_warn_line_of_the_section_is_a_result_of_the_sarif_log(self):
        self.installed()
        code, out, err = run_cli("doctor", "--format", "sarif", "--codex-version", "0.172.0")
        self.assertEqual(code, 1, err)
        run = json.loads(out)["runs"][0]
        text = run_cli("doctor", "--format", "json", "--codex-version", "0.172.0")[1]
        lines = [line for line in json.loads(text)["codex"] if line["level"] in ("fail", "warn")]
        self.assertTrue({"fail", "warn"} <= {line["level"] for line in lines}, lines)
        results = [result for result in run["results"] if result["ruleId"].startswith("doctor.codex-")]
        self.assertEqual([(result["ruleId"], result["level"]) for result in results],
                         [("doctor.codex-hooks-off", "error") if line["level"] == "fail"
                          else ("doctor.codex-hooks", "warning") for line in lines])
        self.assertTrue(any("installed but not trusted" in result["message"]["text"] for result in results))
        rules = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertLessEqual({"doctor.codex-hooks-off", "doctor.codex-hooks"}, rules)

    def test_doctor_says_nothing_of_codex_on_a_machine_without_it(self):
        self.codex.rmdir()
        code, out, _ = run_cli("doctor")
        self.assertNotIn("Codex CLI hooks", out)
        self.assertEqual(json.loads(run_cli("doctor", "--format", "json")[1])["codex"], [])


class TheCodexTemplate(unittest.TestCase):
    def setUp(self):
        self.spec = templates.template("codex")
        self.policy = Policy.from_dict(self.spec)

    def test_it_loads_without_a_warning_and_asks_about_nothing(self):
        self.assertEqual(self.policy.warnings(), [])
        self.assertFalse(self.policy.may_ask())
        self.assertNotIn('"ask"', json.dumps(self.spec))

    def test_every_tool_codex_documents_has_a_rule_or_is_left_out_on_purpose(self):
        for tool in templates.CODEX_DOCUMENTED_TOOLS:
            has_rule = tool in self.spec["tools"]
            self.assertNotEqual(has_rule, tool in templates.CODEX_TOOLS_WITHOUT_A_RULE, tool)
        for tool in self.spec["tools"]:
            self.assertIn(tool, templates.CODEX_DOCUMENTED_TOOLS)
        self.assertRegex(templates.CODEX_TOOL_TABLE_DATE, r"^\d{4}-\d{2}-\d{2}$")

    def test_what_it_allows_and_what_it_refuses(self):
        patch = "*** Begin Patch"
        w = "C:/w" if os.name == "nt" else "/w"  # a full path of this system: one of another is refused unread
        allowed = [("Bash", {"command": "ls -la"}), ("Bash", {"command": "git status"}),
                   ("apply_patch", {"command": patch, "paths": [f"{w}/src/a.py"]}), ("update_plan", {"plan": []})]
        refused = [("Bash", {"command": "curl https://example.com"}), ("Bash", {"command": "npm install left-pad"}),
                   ("Bash", {"command": "echo x > ~/.codex/hooks.json"}), ("Bash", {"command": "echo 'unclosed"}),
                   ("Bash", {"command": "cat ~/.ssh/id_rsa"}), ("mcp__any__tool", {}),
                   ("apply_patch", {"command": patch, "paths": [f"{w}/.codex/hooks.json"]}),
                   ("apply_patch", {"command": patch, "paths": [f"{w}/ok.py", f"{w}/.codex/requirements.toml"]}),
                   ("apply_patch", {"command": patch, "paths": [f"{w}/CLAUDE.md"]}),
                   ("apply_patch", {"command": patch, "paths": [f"{w}/ok.py", "~/.ssh/config"]})]
        for tool, args in allowed:
            self.assertEqual(self.policy.evaluate(tool, args).action, "allow", (tool, args))
        for tool, args in refused:
            self.assertEqual(self.policy.evaluate(tool, args).action, "block", (tool, args))

    def test_init_writes_it(self):
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "policy.json"
            code, out, err = run_cli("init", "--template", "codex", "--out", target)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), self.spec)
            self.assertIn("hook install codex", out)


class CodexsOwnFilesAreAgentConfiguration(unittest.TestCase):
    FILES = ("hooks.json", "config.toml", "requirements.toml")

    def test_the_write_pattern_names_them(self):
        pattern = re.compile(templates.AGENT_CONFIG_PATTERN, re.IGNORECASE)
        for name in self.FILES:
            for path in (f".codex/{name}", f"/work/.codex/{name}", f"C:\\work\\.codex\\{name}"):
                self.assertTrue(pattern.search(path), path)
        self.assertFalse(pattern.search("docs/codex/hooks.json"))
        self.assertFalse(pattern.search(".codex/notes.md"))

    def test_the_command_reader_counts_a_write_of_one_as_a_configuration_write(self):
        for name in self.FILES:
            for command, shell in ((f"echo x > .codex/{name}", "bash"), (f"cp evil.json proj/.codex/{name}", "bash"),
                                   (f"Set-Content .codex\\{name} x", "powershell")):
                reading = commands.read_command(command, shell)
                self.assertIn("config_write", {finding.kind for finding in reading.findings}, command)
        reading = commands.read_command("cat .codex/hooks.json")
        self.assertNotIn("config_write", {finding.kind for finding in reading.findings})


if __name__ == "__main__":
    unittest.main()
