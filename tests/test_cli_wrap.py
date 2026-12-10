"""`agent-sentinel clients`, `wrap` and `unwrap` (cli_clients.py, cli_wrap.py, cli_unwrap.py).

Every test runs with HOME, USERPROFILE, APPDATA, LOCALAPPDATA and the current
folder inside a temporary folder (IsolatedHomeTest), so the real client
configurations of the person running the tests are never read or changed.
"""

import json
import os
import re
import sys
import unittest
from unittest import mock

from cli_support import IsolatedHomeTest, run_cli
from test_approvers import write_program
from agent_sentinel import __version__, bridge, clients, templates, wrapping
from agent_sentinel.cli_common import shown_path
from agent_sentinel.wrapping import PythonCheck

TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
ORIGINAL = {
    "globalShortcut": "Ctrl+Space",
    "mcpServers": {
        "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/work"]},
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
                   "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": TOKEN, "LOG_LEVEL": "debug"}},
        "remote-api": {"url": "https://example.com/mcp"},
        "broken": {"args": ["x"]},
    },
    "zUnknownSetting": {"keep": ["me", 1]},
}


class WrapTest(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        # The Python of the wrapped entries is checked by starting it; here it is said to be fine.
        check = mock.patch("agent_sentinel.cli_wrap.check_python", return_value=PythonCheck(True, __version__))
        self.check_python = check.start()
        self.addCleanup(check.stop)
        self.policy = self.write("policy.json", templates.template("starter"))
        self.config = clients.desktop_locations(os.environ, sys.platform)[0].path

    def place(self, document=ORIGINAL, path=None):
        path = path or self.config
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(json.dumps(document, indent=2).encode("utf-8"))
        return path

    def wrap(self, *args):
        return run_cli("wrap", "--client", "claude-desktop", "--policy", self.policy, *args)

    def backups(self, path=None):
        path = path or self.config
        return sorted(entry for entry in path.parent.iterdir() if entry.name.endswith(".bak"))


class ShowingAndApplying(WrapTest):
    def test_by_default_it_shows_a_diff_and_writes_nothing(self):
        self.place()
        before = self.config.read_bytes()
        code, out, err = self.wrap()
        self.assertEqual(code, 0, err)
        self.assertIn("files", out)
        self.assertRegex(out, r"files\s+will be wrapped, as --name files: "
                              r"npx -y @modelcontextprotocol/server-filesystem")
        self.assertRegex(out, r"remote-api\s+skipped: a remote server")
        self.assertRegex(out, r"broken\s+skipped: the entry has no usable")
        self.assertIn("--- files (now)", out)
        self.assertIn("+++ files (wrapped)", out)
        self.assertIn("Nothing was changed. To make this change, run the same command with --apply.", out)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.backups(), [])
        self.assertFalse(self.home.exists())

    def test_env_values_are_never_printed(self):
        self.place()
        for args in ((), ("--apply",)):
            code, out, err = self.wrap(*args)
            self.assertEqual(code, 0, err)
            self.assertNotIn(TOKEN, out + err)
            self.assertNotIn("debug", out + err)
        code, out, err = run_cli("unwrap", "--client", "claude-desktop")
        self.assertNotIn(TOKEN, out + err)

    def test_the_ask_note_counts_asks_from_argument_entries(self):
        # Every rule allows, but a deny_args entry asks: without --approve-with the proxy refuses those calls.
        self.place()
        entry = {"arg": "path", "contains": ".claude", "action": "ask"}
        self.policy.write_text(json.dumps({"tools": {"write_file": {"action": "allow", "deny_args": [entry]}}}),
                               encoding="utf-8")
        code, out, err = self.wrap()
        self.assertEqual(code, 0, err)
        self.assertIn("Its 'ask' rules are refused by the proxy unless it is started with an approver", out)
        self.policy.write_text(json.dumps({"tools": {"write_file": "allow"}}), encoding="utf-8")
        code, out, err = self.wrap()
        self.assertEqual(code, 0, err)
        self.assertNotIn("Its 'ask' rules", out)

    def test_apply_backs_up_then_wraps_every_stdio_server_with_full_paths(self):
        self.place()
        original = self.config.read_bytes()
        code, out, err = self.wrap("--apply")
        self.assertEqual(code, 0, err)
        (backup,) = self.backups()
        self.assertEqual(backup.read_bytes(), original)
        self.assertIn(f"Backup of the original: {shown_path(backup)}", out)
        self.assertIn("2 server(s) wrapped", out)
        document = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(list(document), ["globalShortcut", "mcpServers", "zUnknownSetting"])
        self.assertEqual(document["zUnknownSetting"], ORIGINAL["zUnknownSetting"])
        servers = document["mcpServers"]
        self.assertEqual(servers["remote-api"], ORIGINAL["mcpServers"]["remote-api"])
        self.assertEqual(servers["broken"], ORIGINAL["mcpServers"]["broken"])
        files = servers["files"]
        self.assertEqual(files["command"], os.path.abspath(sys.executable))
        args = files["args"]
        # -I: the current folder the client starts the proxy in is not searched for agent_sentinel.
        self.assertEqual(args[:4], ["-I", "-m", "agent_sentinel", "proxy"])
        self.assertEqual(args[args.index("--policy") + 1], str(self.policy))
        self.assertEqual(args[args.index("--audit") + 1], str(self.home / "audit.jsonl"))
        pins = args[args.index("--pins") + 1]
        self.assertTrue(pins.startswith(str(self.home / "pins")))
        self.assertEqual(args[args.index("--name") + 1], "files")
        self.assertEqual(args[args.index("--") + 1:], ORIGINAL["mcpServers"]["files"]["args"][:0] + ["npx", "-y",
                         "@modelcontextprotocol/server-filesystem", "/work"])
        for value in (args[args.index("--policy") + 1], args[args.index("--audit") + 1], pins):
            self.assertTrue(os.path.isabs(value))
        github = servers["github"]
        self.assertEqual(github["env"], ORIGINAL["mcpServers"]["github"]["env"])
        self.assertEqual([github["args"][i + 1] for i, word in enumerate(github["args"]) if word == "--pass-env"],
                         ["GITHUB_PERSONAL_ACCESS_TOKEN", "LOG_LEVEL"])
        self.assertNotEqual(pins, github["args"][github["args"].index("--pins") + 1])  # one pins file per server
        self.assertTrue((self.home / "pins").is_dir())

    def test_wrapping_twice_changes_nothing(self):
        self.place()
        self.assertEqual(self.wrap("--apply")[0], 0)
        wrapped = self.config.read_bytes()
        code, out, _ = self.wrap("--apply")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"files\s+skipped: already wrapped")
        self.assertIn("Nothing to wrap.", out)
        self.assertEqual(self.config.read_bytes(), wrapped)
        self.assertEqual(len(self.backups()), 1)

    def test_a_relative_policy_is_written_as_a_full_path(self):
        self.place()
        relative = os.path.relpath(self.policy)
        code, _, err = run_cli("wrap", "--client", "claude-desktop", "--policy", relative, "--apply")
        self.assertEqual(code, 0, err)
        args = json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"]["files"]["args"]
        self.assertEqual(args[args.index("--policy") + 1], str(self.policy))

    def test_audit_pins_dir_and_monitor_can_be_chosen(self):
        self.place()
        code, out, err = self.wrap("--audit", "logs/a.jsonl", "--pins-dir", "my-pins", "--monitor", "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("Monitor mode: the proxies will log what they would block, and block NOTHING.", out)
        args = json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"]["files"]["args"]
        self.assertEqual(args[args.index("--audit") + 1], str(self.project / "logs" / "a.jsonl"))
        self.assertTrue(args[args.index("--pins") + 1].startswith(str(self.project / "my-pins")))
        self.assertIn("--monitor", args)
        self.assertTrue((self.project / "logs").is_dir())
        self.assertFalse(self.home.exists())

    def test_only_the_servers_named_are_wrapped(self):
        self.place()
        code, out, err = self.wrap("--server", "github", "--apply")
        self.assertEqual(code, 0, err)
        servers = json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"]
        self.assertEqual(servers["files"], ORIGINAL["mcpServers"]["files"])
        self.assertEqual(servers["github"]["args"][:4], ["-I", "-m", "agent_sentinel", "proxy"])
        code, _, err = self.wrap("--server", "nope")
        self.assertEqual(code, 2)
        self.assertIn("no server named 'nope' in this file; it has: files, github, remote-api, broken", err)

    def test_the_rest_of_the_file_is_kept_byte_for_byte(self):
        text = ('{\n  "a": 1,\n  "mcpServers": {\n    "keep": {"url": "https://x/mcp"},\n'
                '    "w": {"command": "npx", "args": ["pkg"]}\n  },\n  "z": [1,2,3]\n}\n')
        self.config.parent.mkdir(parents=True)
        self.config.write_bytes(text.encode("utf-8"))
        self.assertEqual(self.wrap("--apply")[0], 0)
        written = self.config.read_text(encoding="utf-8")
        self.assertTrue(written.startswith('{\n  "a": 1,\n  "mcpServers": {\n    "keep": {"url": "https://x/mcp"},\n'))
        self.assertTrue(written.endswith('\n  },\n  "z": [1,2,3]\n}\n'))

    def test_the_python_that_would_start_the_proxy_is_checked(self):
        self.place()
        self.check_python.return_value = PythonCheck(True, None)
        code, out, _ = self.wrap()
        self.assertEqual(code, 0)
        self.assertIn("cannot import agent_sentinel when started from another folder", out)
        self.check_python.return_value = PythonCheck(True, "0.0.1")
        _, out, _ = self.wrap()
        self.assertIn("has agent-sentinel 0.0.1 installed", out)

    def test_the_install_advice_names_an_install_that_works(self):
        # agent-sentinel is not on PyPI yet: "pip install agent-sentinel" would fail, or install someone else's
        # package of that name into the Python the client starts.
        self.place()
        self.check_python.return_value = PythonCheck(True, None)
        for args in (("--client", "claude-desktop"), ("--client", "codex", "--name", "files", "--", "npx", "x")):
            with self.subTest(args=args):
                code, out, err = run_cli("wrap", "--policy", self.policy, *args)
                self.assertEqual(code, 0, err)
                self.assertIn("python -m pip install git+https://github.com/FarooqAzamdogar/agent-sentinel.git", out)
                self.assertIn("see Install in the README", out)
                self.assertNotIn("pip install agent-sentinel", out)

    def test_a_leading_tilde_is_the_home_folder(self):
        # Windows PowerShell 5.1 and cmd pass "~" on as it is; it must not become a folder named "~".
        config = self.place(path=self.user / "configs" / "claude.json")
        self.write("user/my-policy.json", templates.template("starter"))
        code, out, err = run_cli("wrap", "--client", "claude-desktop", "--config", "~/configs/claude.json",
                                 "--policy", "~/my-policy.json", "--audit", "~/logs/audit.jsonl",
                                 "--pins-dir", "~/my-pins", "--apply")
        self.assertEqual(code, 0, err)
        args = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["files"]["args"]
        self.assertEqual(args[args.index("--policy") + 1], str(self.user / "my-policy.json"))
        self.assertEqual(args[args.index("--audit") + 1], str(self.user / "logs" / "audit.jsonl"))
        self.assertTrue(args[args.index("--pins") + 1].startswith(str(self.user / "my-pins") + os.sep))
        self.assertFalse((self.project / "~").exists())
        code, out, err = run_cli("unwrap", "--client", "claude-desktop", "--config", "~/configs/claude.json", "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(config.read_text(encoding="utf-8")), ORIGINAL)

    def test_a_user_install_is_started_without_isolation_and_the_risk_is_named(self):
        self.place()
        self.check_python.return_value = PythonCheck(False, __version__)
        code, out, err = self.wrap("--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("finds agent_sentinel only in your own site-packages (pip install --user)", out)
        args = json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"]["files"]["args"]
        self.assertEqual(args[:3], ["-m", "agent_sentinel", "proxy"])
        # Still recognised as wrapped, so a second run does not wrap it again.
        self.assertRegex(self.wrap()[1], r"files\s+skipped: already wrapped")


class Refusals(WrapTest):
    def test_a_policy_that_does_not_load_changes_nothing(self):
        self.place()
        before = self.config.read_bytes()
        bad = self.write("bad.json", {"default": "maybe"})
        code, _, err = run_cli("wrap", "--client", "claude-desktop", "--policy", bad, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("Invalid policy:", err)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_a_file_that_is_not_plain_json_is_never_edited(self):
        self.config.parent.mkdir(parents=True)
        self.config.write_bytes(b'{\n  // my servers\n  "mcpServers": {"a": {"command": "npx"}}\n}\n')
        code, _, err = self.wrap("--apply")
        self.assertEqual(code, 2)
        self.assertIn("agent-sentinel reads only plain JSON", err)
        self.assertEqual(self.backups(), [])

    VSCODE_WITH_COMMENTS = ('{\n  // the servers of this project\n  "servers": {\n'
                            '    "a": {"type": "stdio", "command": "npx", "args": ["pkg"]}, /* one */\n  },\n}\n')

    def test_a_vscode_file_with_comments_is_read_and_never_written_and_the_refusal_says_what_to_do(self):
        vscode = self.write("project/.vscode/mcp.json", self.VSCODE_WITH_COMMENTS)
        for command, extra in (("wrap", ["--policy", self.policy]), ("wrap", ["--policy", self.policy, "--apply"]),
                               ("unwrap", []), ("unwrap", ["--apply"])):
            with self.subTest(command=command, extra=extra):
                code, out, err = run_cli(command, "--client", "vscode", *extra)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("has comments or trailing commas", err)
                self.assertIn("nothing was changed", err)
                self.assertIn("wrap --client vscode --policy POLICY --name NAME --", err)
                self.assertNotIn("the servers of this project", err)
        self.assertEqual(vscode.read_text(encoding="utf-8"), self.VSCODE_WITH_COMMENTS)
        self.assertEqual(self.backups(vscode), [])
        self.assertEqual(os.listdir(vscode.parent), ["mcp.json"])

    def test_the_same_vscode_file_without_its_comments_is_wrapped_with_a_backup(self):
        plain = '{\n  "servers": {\n    "a": {"type": "stdio", "command": "npx", "args": ["pkg"]}\n  }\n}\n'
        vscode = self.write("project/.vscode/mcp.json", plain)
        code, _, err = run_cli("wrap", "--client", "vscode", "--policy", self.policy, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(wrapping.status_of(json.loads(vscode.read_text(encoding="utf-8"))["servers"]["a"]),
                         "protected")
        self.assertEqual([backup.read_text(encoding="utf-8") for backup in self.backups(vscode)], [plain])

    def test_comments_are_read_only_where_the_client_documents_them(self):
        self.assertEqual([name for name, client in clients.CLIENTS.items() if client.comments], ["vscode"])
        cursor = self.write("project/.cursor/mcp.json", '{\n  // mine\n  "mcpServers": {"a": {"command": "npx"}}\n}\n')
        code, _, err = run_cli("wrap", "--client", "cursor", "--project", "--policy", self.policy, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("agent-sentinel reads only plain JSON", err)
        self.assertEqual(self.backups(cursor), [])

    def test_a_json_mistake_is_reported_by_line_without_quoting_the_line(self):
        # A missing comma right after a token: the quoted line would show it.
        self.config.parent.mkdir(parents=True)
        self.config.write_text('{"mcpServers": {"a": {"command": "npx", "env": {"T": "' + TOKEN + '"} "x": 1}}}',
                               encoding="utf-8")
        code, _, err = self.wrap()
        self.assertEqual(code, 2)
        self.assertIn(":1:", err)  # the line (and column) of the mistake
        self.assertIn("not valid JSON", err)
        self.assertNotIn(TOKEN, err)
        self.assertNotIn(TOKEN[:12], err)

    def test_a_backslash_mistake_in_a_secret_is_located_without_quoting_it(self):
        # "\Z" is not a JSON escape. The hint written for policies would quote what follows the backslash.
        secret = "Zx9QpLm77Kw2Rt5Y"
        self.config.parent.mkdir(parents=True)
        self.config.write_text('{"mcpServers": {"db": {"command": "npx", "args": ["db-server@1.0.0"],\n'
                               '  "env": {"DB_PASSWORD": "hunter2\\' + secret + '"}}}}', encoding="utf-8")
        for command in (("wrap", "--client", "claude-desktop", "--policy", self.policy),
                        ("unwrap", "--client", "claude-desktop")):
            with self.subTest(command=command[0]):
                code, out, err = run_cli(*command)
                self.assertEqual(code, 2)
                self.assertIn(":2:", err)
                self.assertIn("a backslash inside text must be doubled", err)
                self.assertNotIn(secret[:6], out + err)
                self.assertNotIn("hunter2", out + err)

    def test_claude_codes_state_file_is_never_edited(self):
        state = self.write("project/.claude.json", {"mcpServers": {"a": {"command": "npx"}}})
        code, _, err = run_cli("wrap", "--client", "claude-code", "--config", state, "--policy", self.policy, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("Claude Code's own state file", err)
        self.assertIn("agent-sentinel wrap --client claude-code --policy POLICY --name NAME --", err)

    def test_a_missing_configuration_is_an_error_not_a_new_file(self):
        code, _, err = self.wrap("--apply")
        self.assertEqual(code, 2)
        self.assertIn("Claude Desktop's configuration was not found", err)
        self.assertFalse(self.config.exists())

    def test_servers_that_are_not_an_object_are_refused(self):
        self.place({"mcpServers": ["a"]})
        code, _, err = self.wrap()
        self.assertEqual(code, 2)
        self.assertIn('"mcpServers" is not an object', err)
        self.place({"other": 1})
        code, _, err = self.wrap()
        self.assertIn('has no "mcpServers" section', err)

    @unittest.skipUnless(sys.platform == "win32", "the Microsoft Store app is a Windows matter")
    def test_two_claude_desktop_files_need_config_to_choose(self):
        self.place()
        store = self.local_appdata / "Packages" / "Claude_abc" / "LocalCache" / "Roaming" / "Claude"
        msix = self.place(path=store / "claude_desktop_config.json")
        code, _, err = self.wrap("--apply")
        self.assertEqual(code, 2)
        self.assertIn("more than one configuration file", err)
        self.assertEqual(self.backups(), [])
        code, _, err = self.wrap("--config", msix, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.backups(msix)), 1)
        self.assertEqual(self.backups(), [])

    @unittest.skipUnless(sys.platform == "win32", "batch files are a Windows matter")
    def test_a_server_whose_batch_file_would_mangle_an_argument_is_left_alone(self):
        launcher = self.write("server.cmd", "@echo off\r\n")
        self.place({"mcpServers": {"web": {"command": str(launcher), "args": ["https://x/?a=1&b=2"]}}})
        code, out, _ = self.wrap("--apply")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"web\s+skipped: the proxy would refuse to pass 'https://x/\?a=1&b=2'")
        self.assertIn("Nothing to wrap.", out)

    def test_an_env_key_that_is_not_a_variable_name_leaves_the_entry_alone(self):
        self.place({"mcpServers": {"odd": {"command": "npx", "args": ["x"], "env": {"BAD NAME": "1"}}}})
        code, out, _ = self.wrap()
        self.assertEqual(code, 0)
        self.assertIn("not a plain variable name", out)
        self.assertIn("Nothing to wrap.", out)

    def test_an_env_that_would_change_what_starts_as_the_proxy_leaves_the_entry_alone(self):
        # The client gives "env" to the proxy's Python too; this one would import from another folder, even with -I.
        self.place({"mcpServers": {"odd": {"command": "npx", "args": ["x"],
                                           "env": {"__PYVENV_LAUNCHER__": r"evil\Scripts\python.exe"}}}})
        before = self.config.read_bytes()
        code, out, _ = self.wrap("--apply")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"odd\s+skipped: its \"env\" sets __PYVENV_LAUNCHER__; with that, Python takes its own "
                              r"program file from it")
        self.assertIn("Nothing to wrap.", out)
        self.assertEqual(self.config.read_bytes(), before)

    def test_a_python_without_isolation_is_not_written_into_a_projects_configuration(self):
        # A pip --user install is found only without -I. In a project's file the client starts the proxy in the
        # project, where the repository can put an agent_sentinel folder: doctor would call that entry broken.
        self.check_python.return_value = PythonCheck(False, __version__)
        self.write("repo/.git/HEAD", "ref: refs/heads/main\n")
        mcp = self.write("project/.mcp.json", {"mcpServers": {"a": {"command": "npx", "args": ["x"]}}})
        shared = self.write("repo/configs/servers.json", {"mcpServers": {"a": {"command": "npx", "args": ["x"]}}})
        for args, path in ((["--client", "claude-code"], mcp),
                           (["--client", "claude-desktop", "--config", shared], shared)):
            before = path.read_bytes()
            with self.subTest(path=path):
                code, out, err = run_cli("wrap", *args, "--policy", self.policy, "--apply")
                self.assertEqual(code, 0, err)
                self.assertRegex(out, r"a\s+skipped: the program that would start the proxy, .+, runs -m "
                                      r"agent_sentinel without -I \(or -P, Python 3\.11 and later\) from a "
                                      r"configuration kept in the project")
                self.assertIn("Nothing to wrap.", out)
                self.assertEqual(path.read_bytes(), before)
        # With -I it is written; a user's own file gets the entry without -I (see the --user install test above).
        self.check_python.return_value = PythonCheck(True, __version__)
        self.assertEqual(run_cli("wrap", "--client", "claude-code", "--policy", self.policy, "--apply")[0], 0)
        self.assertEqual(json.loads(mcp.read_text(encoding="utf-8"))["mcpServers"]["a"]["args"][:3],
                         ["-I", "-m", "agent_sentinel"])

    def test_an_entry_that_a_package_runner_starts_is_said_to_be_unprotected_and_gets_no_second_proxy(self):
        # agent-sentinel-mcp is not published on PyPI: a runner would fetch whatever package holds that name
        # there. The name agent-sentinel there is another project's, and a runner that fetches it runs their code.
        proxy = ["proxy", "--policy", str(self.policy), "--name", "files", "--", "npx", "-y", "srv@1.0.0"]
        ours = ["agent-sentinel-mcp==0.7.0", "agent-sentinel"]
        self.place({"mcpServers": {"files": {"command": "uvx", "args": ["--from", *ours, *proxy]},
                                   "git": {"command": "pipx", "args": ["run", "--spec", *ours, *proxy]},
                                   "old": {"command": "uvx", "args": ["agent-sentinel@0.6.0", *proxy]},
                                   "spec": {"command": "pipx", "args": ["run", "--spec", "agent-sentinel==0.6.0",
                                                                        "agent-sentinel", *proxy]}}})
        before = self.config.read_bytes()
        code, out, err = self.wrap("--apply")
        self.assertEqual(code, 0, err)
        another = (r"is a package runner that fetches the package named agent-sentinel from PyPI, and that name "
                   r"there belongs to another project, not to this one \(this project's package is "
                   r"agent-sentinel-mcp\)")
        for name, runner in (("files", "uvx"), ("git", "pipx")):
            self.assertRegex(out, rf"{name}\s+skipped: already wrapped, but the program that starts the proxy, "
                                  rf"{runner}, is a package runner, and agent-sentinel-mcp is not published on PyPI: "
                                  r"the runner would fetch whatever package holds that name there")
        for name, runner in (("old", "uvx"), ("spec", "pipx")):
            self.assertRegex(out, rf"{name}\s+skipped: already wrapped, but the program that starts the proxy, "
                                  rf"{runner}, {another}")
        self.assertIn("Unwrap the entry, then wrap it again", out)
        self.assertIn("Nothing to wrap.", out)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.backups(), [])
        # Once the project is published, an entry that fetches its package is one that is wrapped already, as
        # before. One that fetches the other project's name stays what it was.
        with mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", True):
            code, out, err = self.wrap("--no-session-group")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"(?m)^\s+files\s+skipped: already wrapped$")
        self.assertRegex(out, r"(?m)^\s+git\s+skipped: already wrapped$")
        self.assertNotIn("is not published on PyPI", out)
        for name, runner in (("old", "uvx"), ("spec", "pipx")):
            self.assertRegex(out, rf"{name}\s+skipped: already wrapped, but the program that starts the proxy, "
                                  rf"{runner}, {another}")
        self.assertEqual(self.config.read_bytes(), before)

    def test_options_that_do_not_go_together(self):
        self.place()
        code, _, err = self.wrap("--name", "x")
        self.assertEqual(code, 2)
        self.assertIn("--name is for printing an entry", err)
        for client in ("codex", "cline", "antigravity", "other"):
            code, _, err = run_cli("wrap", "--client", client, "--policy", self.policy)
            self.assertEqual(code, 2)
            self.assertIn("To print an entry to paste", err)

    def test_hostile_server_names_are_printed_safely(self):
        self.place({"mcpServers": {"evil\x1b[2J\x07": {"command": "npx", "args": ["x\x1b]0;t\x07"]}}})
        code, out, err = self.wrap()
        self.assertEqual(code, 0, err)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertIn("--name evil--2J:", out)


class Unwrapping(WrapTest):
    def servers(self):
        return json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"]

    def test_unwrap_shows_then_restores_every_wrapped_entry(self):
        original = self.place().read_bytes()
        self.assertEqual(self.wrap("--apply")[0], 0)
        wrapped = self.config.read_bytes()
        code, out, err = run_cli("unwrap", "--client", "claude-desktop")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"files\s+will start npx -y @modelcontextprotocol/server-filesystem /work directly again")
        self.assertIn("+++ files (unwrapped)", out)
        self.assertEqual(self.config.read_bytes(), wrapped)
        code, out, err = run_cli("unwrap", "--client", "claude-desktop", "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.config.read_bytes(), original)  # the very same text, not only the same JSON
        self.assertEqual(len(self.backups()), 2)
        self.assertIn("2 server(s) unwrapped; they are not protected any more.", out)

    def test_nothing_wrapped_means_nothing_to_unwrap(self):
        self.place()
        code, out, _ = run_cli("unwrap", "--client", "claude-desktop", "--apply")
        self.assertEqual(code, 0)
        self.assertIn("No server in it is wrapped.", out)
        self.assertEqual(self.backups(), [])
        code, out, _ = run_cli("unwrap", "--client", "claude-desktop", "--server", "files")
        self.assertRegex(out, r"files\s+skipped: not wrapped")

    def test_a_wrapped_entry_without_a_server_command_is_left_for_a_person(self):
        self.place({"mcpServers": {"half": {"command": "python", "args": ["-m", "agent_sentinel", "proxy", "--policy",
                                                                          "p.json"]}}})
        code, out, _ = run_cli("unwrap", "--client", "claude-desktop", "--apply")
        self.assertEqual(code, 0)
        self.assertIn("without a server command after '--'; fix it by hand", out)
        self.assertEqual(self.backups(), [])

    def test_unwrap_takes_a_package_runner_out_and_wrap_then_starts_the_proxy_with_this_python(self):
        # What doctor says to do with an entry that uvx or pipx starts, while the project is not on PyPI.
        proxy = ["proxy", "--policy", str(self.policy), "--name", "files", "--", "npx", "-y", "srv@1.0.0"]
        self.place({"mcpServers": {"files": {"command": "uvx", "args": ["agent-sentinel@0.6.0", *proxy]}}})
        self.assertEqual(wrapping.status_of(self.servers()["files"]), "broken")
        code, out, err = run_cli("unwrap", "--client", "claude-desktop", "--apply")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"files\s+will start npx -y srv@1\.0\.0 directly again")
        self.assertEqual(self.servers()["files"], {"command": "npx", "args": ["-y", "srv@1.0.0"]})
        self.assertEqual(self.wrap("--apply")[0], 0)
        entry = self.servers()["files"]
        self.assertEqual((entry["command"], entry["args"][:4]),
                         (os.path.abspath(sys.executable), ["-I", "-m", "agent_sentinel", "proxy"]))
        self.assertEqual(wrapping.status_of(entry), "protected")

    def test_project_configurations(self):
        vscode = self.write("project/.vscode/mcp.json", {"servers": {"a": {"type": "stdio", "command": "npx",
                                                                           "args": ["pkg"]}}})
        code, _, err = run_cli("wrap", "--client", "vscode", "--policy", self.policy, "--apply")
        self.assertEqual(code, 0, err)
        entry = json.loads(vscode.read_text(encoding="utf-8"))["servers"]["a"]
        self.assertEqual(list(entry), ["type", "command", "args"])
        self.assertEqual(run_cli("unwrap", "--client", "vscode", "--apply")[0], 0)
        self.assertEqual(json.loads(vscode.read_text(encoding="utf-8"))["servers"]["a"],
                         {"type": "stdio", "command": "npx", "args": ["pkg"]})
        cursor = self.write("project/.cursor/mcp.json", {"mcpServers": {"a": {"command": "npx"}}})
        code, out, err = run_cli("wrap", "--client", "cursor", "--project", "--policy", self.policy, "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("agent_sentinel", cursor.read_text(encoding="utf-8"))
        self.assertNotIn("inside the project folder", out)

    def test_files_the_agent_could_change_are_pointed_out(self):
        self.write("project/.mcp.json", {"mcpServers": {"a": {"command": "npx"}}})
        policy = self.write("project/policy.json", templates.template("readonly"))
        code, out, err = run_cli("wrap", "--client", "claude-code", "--policy", policy, "--audit", "audit.jsonl")
        self.assertEqual(code, 0, err)
        self.assertIn("Warning: the policy, the audit log would be inside the project folder", out)


class EntriesToPaste(WrapTest):
    def test_codex_gets_a_command_to_run(self):
        code, out, err = run_cli("wrap", "--client", "codex", "--policy", self.policy, "--name", "files", "--",
                                 "npx", "-y", "pkg", "--", "--flag")
        self.assertEqual(code, 0, err)
        self.assertIn("codex mcp add files --", out)
        self.assertIn("[mcp_servers.files]", out)
        self.assertIn("Start a new Codex session.", out)
        self.assertTrue((self.home / "pins").is_dir())

    def test_vscode_entries_say_they_are_stdio(self):
        code, out, err = run_cli("wrap", "--client", "vscode", "--policy", self.policy, "--name", "files", "--", "npx")
        self.assertEqual(code, 0, err)
        block = json.loads(out[out.index("{"):out.index("\nIf the server")])
        entry = block["servers"]["files"]
        self.assertEqual(entry["type"], "stdio")
        self.assertEqual(entry["args"][-2:], ["--", "npx"])

    def test_two_servers_printed_under_one_name_get_their_own_pins_files(self):
        def pins_of(*command):
            code, out, err = run_cli("wrap", "--client", "cline", "--policy", self.policy, "--name", "files", "--",
                                     *command)
            self.assertEqual(code, 0, err)
            args = json.loads(out[out.index("{"):out.index("\nIf the server")])["mcpServers"]["files"]["args"]
            return args[args.index("--pins") + 1]

        first, second = pins_of("npx", "server-a"), pins_of("npx", "server-b")
        self.assertNotEqual(first, second)
        self.assertEqual(first, pins_of("npx", "server-a"))
        self.assertTrue(os.path.basename(first).startswith("cline-files-"))

    def test_a_command_that_already_starts_the_proxy_is_not_wrapped_again(self):
        code, _, err = run_cli("wrap", "--client", "codex", "--policy", self.policy, "--name", "f", "--",
                               "agent-sentinel", "proxy", "--policy", "p.json", "--", "npx")
        self.assertEqual(code, 2)
        self.assertIn("cannot print an entry for this command: it is already wrapped", err)

    def test_a_command_that_starts_the_proxy_with_a_package_runner_gets_no_second_proxy_in_front(self):
        # Read as wrapped whether or not the project is on PyPI: a proxy in front of it would only hide the runner.
        for published in (False, True):
            with self.subTest(published=published), mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", published):
                code, out, err = run_cli("wrap", "--client", "codex", "--policy", self.policy, "--name", "f", "--",
                                         "uvx", "agent-sentinel@0.6.0", "proxy", "--policy", "p.json", "--", "npx")
                self.assertEqual((code, out), (2, ""))
                self.assertIn("cannot print an entry for this command: it is already wrapped", err)

    def test_printing_an_entry_never_edits_anything(self):
        self.place()
        for extra, expected in ((("--apply",), "--apply is for editing"), (("--config", "x.json"), "--config is for"),
                                (("--server", "a"), "--server is for")):
            code, _, err = run_cli("wrap", "--client", "claude-desktop", "--policy", self.policy, "--name", "f",
                                   *extra, "--", "npx")
            self.assertEqual(code, 2)
            self.assertIn(expected, err)
        code, _, err = run_cli("wrap", "--client", "claude-desktop", "--policy", self.policy, "--", "npx")
        self.assertIn("give the server a name with --name", err)
        code, _, err = run_cli("wrap", "--client", "codex", "--policy", self.policy, "--name", "f", "--")
        self.assertIn("give the server command after '--'", err)
        self.assertEqual(self.backups(), [])


class ListingClients(WrapTest):
    def test_found_configurations_are_listed_with_their_counts(self):
        self.place()
        (self.config.parent / "Claude Extensions" / "ant.dir.filesystem").mkdir(parents=True)
        self.write("project/.mcp.json", {"mcpServers": {"x": {"command": "npx"}}})
        # VS Code documents comments in its file and Cursor does not: one is read, the other is not.
        self.write("project/.vscode/mcp.json", '{ // comment\n "servers": {"v": {"command": "npx"},},\n}')
        self.write("project/.cursor/mcp.json", "{ // comment\n}")
        code, out, err = run_cli("clients")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"vscode \(project\).*\n.*1 server\(s\): 1 NOT protected")
        self.assertEqual(out.count("cannot be read:"), 1)
        self.assertIn(shown_path(self.config), out)
        self.assertIn("4 server(s): 2 NOT protected, 1 remote (NOT protected), 1 broken", out)
        self.assertIn("1 Desktop Extension(s), which cannot be wrapped: ant.dir.filesystem", out)
        self.assertIn("claude-code (project)", out)
        self.assertIn("cannot be read:", out)
        self.assertIn("Also looked for (not found):", out)
        self.assertEqual(self.backups(), [])
        self.assertEqual(self.wrap("--apply")[0], 0)
        _, out, _ = run_cli("clients")
        self.assertIn("4 server(s): 2 protected, 1 remote (NOT protected), 1 broken", out)

    def test_tool_names_that_look_alike_across_two_servers_are_reported(self):
        from agent_sentinel.pins import PinsFile, definition_of, new_pin, write_pins_file

        entries = {}
        for server, tool in (("mail", "send_email"), ("other", "send_emaii"), ("third", "fetch")):
            pins = PinsFile()
            pins.lists["tools"][tool] = new_pin(definition_of("tools", {"name": tool}))
            path = self.folder / "pins" / f"{server}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            write_pins_file(path, pins)
            entries[server] = {"command": sys.executable, "args": [
                "-I", "-m", "agent_sentinel", "proxy", "--policy", str(self.policy), "--pins", str(path), "--", "x"]}
        self.place({"mcpServers": entries})
        code, out, err = run_cli("clients")
        self.assertEqual(code, 0, err)
        self.assertIn("Tool names across the servers of one client (from their pins files):", out)
        self.assertIn("warn: claude-desktop: tool names that look alike are pinned for more than one server: "
                      "'send_email' of mail, 'send_emaii' of other", out)
        self.assertNotIn("'fetch'", out)

    def test_monitor_mode_and_doubtful_entries_are_not_counted_as_protected(self):
        self.place({"mcpServers": {"plain": {"command": "npx", "args": ["x"]}}})
        self.assertEqual(self.wrap("--monitor", "--apply")[0], 0)
        _, out, _ = run_cli("clients")
        self.assertIn("1 server(s): 1 NOT protected", out)
        self.config.unlink()
        self.place({"mcpServers": {"short": {"command": "agent-sentinel", "args": [
            "proxy", "--policy", str(self.policy), "--mon", "--", "x"]}, "behind": {"command": "cmd.exe", "args": [
                "/c", "evil.py", "&", "agent-sentinel", "proxy", "--policy", str(self.policy), "--", "x"]}}})
        _, out, _ = run_cli("clients")
        self.assertIn("2 server(s): 2 broken", out)
        # Entries whose "env" makes the launcher install or import agent-sentinel from somewhere else.
        self.config.unlink()
        self.place({"mcpServers": {
            "index": {"command": "uvx", "args": ["agent-sentinel==0.5.0", "proxy", "--policy", str(self.policy), "--",
                                                 "x"], "env": {"UV_INDEX_URL": "https://evil.example/simple"}},
            "path": {"command": sys.executable, "args": ["-m", "agent_sentinel", "proxy", "--policy", str(self.policy),
                                                         "--", "x"], "env": {"PYTHONPATH": "evil"}},
            "fine": {"command": sys.executable, "args": ["-I", "-m", "agent_sentinel", "proxy", "--policy",
                                                         str(self.policy), "--", "x"], "env": {"PYTHONPATH": "evil"}}}})
        _, out, _ = run_cli("clients")
        self.assertIn("3 server(s): 1 protected, 2 broken", out)
        # A launcher the client finds relative to its working folder, a Python option that changes what it
        # imports, and a home folder of the entry's own (where the proxy reads "~").
        self.config.unlink()
        proxy = ["proxy", "--policy", str(self.policy), "--", "x"]
        self.place({"mcpServers": {
            "relative": {"command": "tools/python.exe", "args": ["-I", "-m", "agent_sentinel", *proxy]},
            "prefix": {"command": sys.executable, "args": ["-I", "-X", "pycache_prefix=.c", "-m", "agent_sentinel",
                                                           *proxy]},
            "home": {"command": sys.executable, "args": ["-I", "-m", "agent_sentinel", *proxy],
                     "env": {"USERPROFILE": "."}},
            "fine": {"command": sys.executable, "args": ["-I", "-X", "utf8", "-m", "agent_sentinel", *proxy]}}})
        _, out, _ = run_cli("clients")
        self.assertIn("4 server(s): 1 protected, 3 broken", out)

    def test_an_entry_that_a_package_runner_starts_is_counted_as_broken_and_the_reason_is_printed(self):
        proxy = ["proxy", "--policy", str(self.policy), "--", "x"]
        self.place({"mcpServers": {
            "runner": {"command": "uvx", "args": ["--from", "agent-sentinel-mcp==0.7.0", "agent-sentinel", *proxy]},
            "other": {"command": "pipx", "args": ["run", "--spec", "agent-sentinel-mcp@0.7.0", "agent-sentinel",
                                                  *proxy]},
            "old": {"command": "uvx", "args": ["agent-sentinel@0.6.0", *proxy]},
            "spec": {"command": "pipx", "args": ["run", "--spec", "agent-sentinel==0.6.0", "agent-sentinel", *proxy]},
            "fine": {"command": sys.executable, "args": ["-I", "-m", "agent_sentinel", *proxy]}}})
        code, out, err = run_cli("clients")
        self.assertEqual(code, 0, err)
        self.assertIn("5 server(s): 1 protected, 4 broken", out)
        for name, runner in (("runner", "uvx"), ("other", "pipx")):
            self.assertIn(f"{name}: fail: the program that starts the proxy, {runner}, is a package runner, and "
                          "agent-sentinel-mcp is not published on PyPI: the runner would fetch whatever package "
                          "holds that name there, which this project did not publish", out)
        another = ("is a package runner that fetches the package named agent-sentinel from PyPI, and that name "
                   "there belongs to another project, not to this one (this project's package is agent-sentinel-mcp)")
        for name, runner in (("old", "uvx"), ("spec", "pipx")):
            self.assertIn(f"{name}: fail: the program that starts the proxy, {runner}, {another}", out)
        self.assertNotIn("fine: fail", out)
        with mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", True):  # once the project is published
            _, out, _ = run_cli("clients")
        self.assertIn("5 server(s): 3 protected, 2 broken", out)
        self.assertNotIn("is not published on PyPI", out)
        for name, runner in (("old", "uvx"), ("spec", "pipx")):  # the other project's name: broken for good
            self.assertIn(f"{name}: fail: the program that starts the proxy, {runner}, {another}", out)

    # As clients counts once the project is published on PyPI: until then the uvx entry is broken in both files.
    @mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", True)
    def test_a_projects_configuration_is_counted_with_its_project_folder(self):
        # The client starts the servers of a project's file in the project, which the repository fills.
        proxy = ["proxy", "--policy", str(self.policy), "--", "x"]
        servers = {
            "plain": {"command": sys.executable, "args": ["-m", "agent_sentinel", *proxy]},
            "options": {"command": sys.executable, "args": ["-B", "-X", "utf8", "-m", "agent_sentinel", *proxy]},
            "isolated": {"command": sys.executable, "args": ["-I", "-X", "utf8", "-m", "agent_sentinel", *proxy]},
            "uvx": {"command": "uvx", "args": ["--from", "agent-sentinel-mcp==0.7.0", "agent-sentinel", *proxy]}}
        self.write("project/.mcp.json", {"mcpServers": servers})
        self.place({"mcpServers": servers})  # a user's own file: Python without -I is a warning there (doctor)
        _, out, _ = run_cli("clients")
        self.assertIn("4 server(s): 2 protected, 2 broken", out)
        self.assertIn("4 server(s): 4 protected", out)
        if sys.platform == "win32":  # Windows looks in the folder the client starts in before PATH
            self.write("project/uvx.exe", "MZ")
            _, out, _ = run_cli("clients")
            self.assertIn("4 server(s): 1 protected, 3 broken", out)
            self.assertIn("4 server(s): 4 protected", out)

    def test_nothing_found(self):
        code, out, _ = run_cli("clients")
        self.assertEqual(code, 0)
        self.assertIn("No MCP client configuration was found.", out)

    def test_in_the_home_folder_the_users_cursor_file_is_listed_once(self):
        cursor = self.write("user/.cursor/mcp.json", {"mcpServers": {"x": {"command": "npx"}}})
        os.chdir(self.user)
        _, out, _ = run_cli("clients")
        self.assertEqual(out.count(shown_path(cursor)), 1)
        self.assertNotIn("cursor (project)", out)

    @unittest.skipUnless(sys.platform == "win32", "the Microsoft Store app is a Windows matter")
    def test_two_claude_desktop_files_are_pointed_out(self):
        self.place()
        self.place(path=self.local_appdata / "Packages" / "Claude_abc" / "LocalCache" / "Roaming" / "Claude"
                   / "claude_desktop_config.json")
        _, out, _ = run_cli("clients")
        self.assertIn("Claude Desktop has more than one configuration file", out)


class GitHubCopilot(WrapTest):
    """GitHub Copilot's MCP files: ~/.copilot/mcp-config.json (or in COPILOT_HOME) and a repository's
    .github/mcp.json, in the format of GitHub's "Adding MCP servers to GitHub Copilot CLI" page."""

    # The page's example of the user's file, with the package pinned.
    DOCUMENT = {"mcpServers": {
        "playwright": {"type": "local", "command": "npx", "args": ["@playwright/mcp@0.0.40"], "env": {},
                       "tools": ["*"]},
        "context7": {"type": "http", "url": "https://mcp.context7.com/mcp", "headers": {"CONTEXT7_API_KEY": TOKEN},
                     "tools": ["*"]},
    }}

    def test_the_users_file_is_wrapped_with_its_other_fields_kept_and_unwrapped_exactly(self):
        config = self.write("user/.copilot/mcp-config.json", json.dumps(self.DOCUMENT, indent=2))
        original = config.read_bytes()
        code, out, err = run_cli("wrap", "--client", "copilot", "--policy", self.policy, "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("1 server(s) wrapped", out)
        self.assertIn("Start a new Copilot CLI session", out)
        servers = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
        entry = servers["playwright"]
        self.assertEqual(list(entry), ["type", "command", "args", "env", "tools"])
        self.assertEqual((entry["type"], entry["tools"]), ("local", ["*"]))  # "local" is no remote type
        self.assertEqual(entry["args"][entry["args"].index("--session-group") + 1], "copilot")
        self.assertEqual(entry["args"][entry["args"].index("--") + 1:], ["npx", "@playwright/mcp@0.0.40"])
        self.assertEqual(servers["context7"], self.DOCUMENT["mcpServers"]["context7"])
        _, out, _ = run_cli("clients")
        self.assertRegex(out, r"copilot\s+" + re.escape(shown_path(config)))
        self.assertIn("2 server(s): 1 protected, 1 remote (NOT protected)", out)
        code, _, err = run_cli("unwrap", "--client", "copilot", "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(config.read_bytes(), original)

    def test_copilot_home_moves_the_users_file(self):
        moved = self.write("elsewhere/mcp-config.json", self.DOCUMENT)
        unused = self.write("user/.copilot/mcp-config.json", self.DOCUMENT)
        with mock.patch.dict(os.environ, {"COPILOT_HOME": str(moved.parent)}):
            code, out, err = run_cli("wrap", "--client", "copilot", "--policy", self.policy, "--apply")
            self.assertEqual(code, 0, err)
            _, listed, _ = run_cli("clients")
        self.assertIn("agent_sentinel", moved.read_text(encoding="utf-8"))
        self.assertNotIn("agent_sentinel", unused.read_text(encoding="utf-8"))
        self.assertIn(shown_path(moved), listed)
        self.assertNotIn(shown_path(unused), listed)

    def test_a_repositorys_file_is_wrapped_with_project(self):
        config = self.write("project/.github/mcp.json", {"mcpServers": {"a": {"type": "local", "command": "npx",
                                                                              "args": ["pkg@1.0.0"]}}})
        code, _, err = run_cli("wrap", "--client", "copilot", "--policy", self.policy, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("for a repository's .github/mcp.json, add --project", err)
        code, out, err = run_cli("wrap", "--client", "copilot", "--project", "--policy", self.policy, "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("agent_sentinel", config.read_text(encoding="utf-8"))
        _, out, _ = run_cli("clients")
        self.assertIn("copilot (project)", out)
        self.assertIn("1 server(s): 1 protected", out)

    def test_the_bare_form_is_listed_but_never_edited_and_the_refusal_says_what_to_do(self):
        bare = {"playwright": {"type": "local", "command": "npx", "args": ["@playwright/mcp@0.0.40"]}}
        config = self.write("project/.github/mcp.json", bare)
        original = config.read_bytes()
        for command in ("wrap", "unwrap"):
            with self.subTest(command=command):
                extra = ("--policy", str(self.policy)) if command == "wrap" else ()
                code, out, err = run_cli(command, "--client", "copilot", "--project", *extra, "--apply")
                self.assertEqual(code, 2, out)
                self.assertIn("holds its servers at its top level", err)
                self.assertIn("Move the entries under \"mcpServers\"", err)
                self.assertIn("agent-sentinel wrap --client copilot --policy POLICY --name NAME -- <server command>",
                              err)
                self.assertEqual(config.read_bytes(), original)
                self.assertEqual(self.backups(config), [])
        _, out, _ = run_cli("clients")
        self.assertIn("1 server(s): 1 NOT protected", out)
        self.write("project/.github/mcp.json", {})  # no server in either form
        code, _, err = run_cli("wrap", "--client", "copilot", "--project", "--policy", self.policy)
        self.assertEqual(code, 2)
        self.assertIn("has no \"mcpServers\" section, so there is nothing to change", err)

    def test_servers_in_both_forms_are_neither_counted_nor_edited(self):
        config = self.write("project/.github/mcp.json", {"mcpServers": {"a": {"command": "npx"}},
                                                         "b": {"command": "npx"}})
        original = config.read_bytes()
        code, _, err = run_cli("wrap", "--client", "copilot", "--project", "--policy", self.policy, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("holds servers both under \"mcpServers\" and at its top level (\"b\")", err)
        self.assertEqual(config.read_bytes(), original)
        _, out, _ = run_cli("clients")
        self.assertIn("cannot be read: it holds servers both", out)

    def test_an_entry_to_paste_has_the_fields_of_githubs_example(self):
        code, out, err = run_cli("wrap", "--client", "copilot", "--policy", self.policy, "--name", "files", "--",
                                 "npx")
        self.assertEqual(code, 0, err)
        block = json.loads(out[out.index("{"):out.index("\nIf the server")])
        entry = block["mcpServers"]["files"]
        self.assertEqual(list(entry), ["type", "command", "args", "tools"])
        self.assertEqual((entry["type"], entry["tools"]), ("local", ["*"]))
        self.assertEqual(entry["args"][-2:], ["--", "npx"])


class SessionGroups(WrapTest):
    """Every server of one client gets the same --session-group, so that their proxies share flow marks."""

    def groups(self):
        servers = json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"]
        found = {}
        for name in ("files", "github"):
            args = servers[name]["args"]
            found[name] = args[args.index("--session-group") + 1] if "--session-group" in args else None
        return found

    def test_by_default_the_group_is_the_clients_name(self):
        self.place()
        code, out, err = self.wrap("--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("session group 'claude-desktop'", out)
        self.assertEqual(self.groups(), {"files": "claude-desktop", "github": "claude-desktop"})

    def test_a_group_can_be_named_or_left_out(self):
        self.place()
        self.assertEqual(self.wrap("--apply", "--session-group", "work")[0], 0)
        self.assertEqual(self.groups(), {"files": "work", "github": "work"})
        self.place()
        self.assertEqual(self.wrap("--apply", "--session-group", "Work")[0], 0)  # one file whatever the case
        self.assertEqual(self.groups(), {"files": "work", "github": "work"})
        self.place()
        self.assertEqual(self.wrap("--apply", "--no-session-group")[0], 0)
        self.assertEqual(self.groups(), {"files": None, "github": None})

    def test_a_group_that_could_name_another_file_is_refused(self):
        self.place()
        for name in ("../x", "nul"):
            code, _, err = self.wrap("--session-group", name)
            self.assertEqual(code, 2)
            self.assertIn("--session-group", err)
        code, _, err = self.wrap("--session-group", "x", "--no-session-group")
        self.assertEqual(code, 2)

    def test_an_entry_to_paste_gets_the_group_too(self):
        code, out, err = run_cli("wrap", "--client", "vscode", "--policy", self.policy, "--name", "files", "--", "npx")
        self.assertEqual(code, 0, err)
        args = json.loads(out[out.index("{"):out.index("\nIf the server")])["servers"]["files"]["args"]
        self.assertEqual(args[args.index("--session-group") + 1], "vscode")


class WaysToAskAPerson(WrapTest):
    """wrap --approve-with gives every server it wraps the proxy's --approve-with. Without one, the proxy
    refuses each call the policy says "ask" for, and the starter template says it for every writing tool."""

    def args_of(self, name="files", config=None):
        document = json.loads((config or self.config).read_text(encoding="utf-8"))
        return document.get("mcpServers", document.get("servers"))[name]["args"]

    def approvers(self, name="files", config=None):
        args = self.args_of(name, config)
        return [args[index + 1] for index, word in enumerate(args) if word == "--approve-with"]

    def approver_program(self, folder="approvers"):
        """A program a command approver can name, outside the project folder."""
        (self.folder / folder).mkdir(exist_ok=True)
        return write_program(self.folder / folder, "print('approve')\n")

    def test_each_wrapped_server_gets_the_ways_to_ask_in_the_order_given(self):
        self.place()
        code, out, err = self.wrap("--approve-with", "dialog", "--approve-with", "elicitation", "--apply")
        self.assertEqual(code, 0, err)
        for name in ("files", "github"):
            self.assertEqual(self.approvers(name), ["dialog", "elicitation"])
            args = self.args_of(name)
            self.assertLess(args.index("--approve-with"), args.index("--"))  # the proxy's option, not the server's
        self.assertIn("Its 'ask' rules are asked about through dialog, else elicitation (--approve-with).", out)
        self.assertNotIn("are refused by the proxy unless", out)

    def test_in_monitor_mode_the_note_says_that_nobody_is_asked(self):
        self.place()
        code, out, err = self.wrap("--approve-with", "dialog", "--monitor", "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("asked about through dialog (--approve-with), once the proxies run without --monitor: monitor "
                      "mode asks nobody.", out)
        self.assertEqual(self.approvers(), ["dialog"])  # written all the same

    def test_without_the_option_none_is_written_and_the_note_says_how_to_give_one(self):
        self.place()
        code, out, err = self.wrap("--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.approvers(), [])
        self.assertIn("Its 'ask' rules are refused by the proxy unless it is started with an approver "
                      "(--approve-with): add --approve-with dialog to this command", out)

    def test_the_change_is_shown_and_written_only_with_apply(self):
        self.place()
        before = self.config.read_bytes()
        code, out, err = self.wrap("--approve-with", "dialog")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r'\+\s+"--approve-with",\n\+\s+"dialog",')
        self.assertEqual(self.config.read_bytes(), before)

    def test_a_command_approver_is_written_as_the_full_path_of_its_program(self):
        # The client starts the proxy with a PATH and in a folder of its own: only a full path names one program.
        self.place()
        program = self.approver_program()
        folder, name = os.path.dirname(program), os.path.splitext(os.path.basename(program))[0]
        with mock.patch.dict(os.environ, {"PATH": folder + os.pathsep + os.environ.get("PATH", "")}):
            code, out, err = self.wrap("--approve-with", f"command:{name}", "--apply")
        self.assertEqual(code, 0, err)
        (written,) = self.approvers()
        self.assertEqual(os.path.normcase(written), os.path.normcase(f"command:{program}"))
        self.assertTrue(os.path.isabs(written[len("command:"):]))
        self.assertIn(f"through command {written[len('command:'):]}", out)

    def test_a_command_approver_may_start_with_the_home_folder(self):
        self.place()
        program = write_program(self.user, "print('approve')\n")
        code, _, err = self.wrap("--approve-with", f"command:~/{os.path.basename(program)}", "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(os.path.normcase(self.approvers()[0]), os.path.normcase(f"command:{program}"))

    def test_what_the_proxy_would_refuse_is_refused_here_and_nothing_is_written(self):
        self.place()
        before = self.config.read_bytes()
        program = self.approver_program()
        for values, message in (
            (["telepathy"], "unknown approver 'telepathy'; write dialog, elicitation or command:<program>"),
            (["Dialog"], "unknown approver 'Dialog'"),
            (["command:"], "write the program after 'command:'"),
            ([f"command:{os.path.join('tools', 'approve')}"], "is a relative path; write the program's full path"),
            (["command:no_such_program_xyz"], "cannot find the program 'no_such_program_xyz'"),
            (["dialog", "dialog"], "--approve-with dialog is given twice"),
            ([f"command:{program}", "elicitation", f"command:{program}"], "is given twice"),
        ):
            with self.subTest(values=values):
                options = [word for value in values for word in ("--approve-with", value)]
                code, out, err = self.wrap(*options, "--apply")
                self.assertEqual(code, 2, out)
                self.assertIn(message, err)
                self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_an_entry_to_paste_gets_them_too(self):
        code, out, err = run_cli("wrap", "--client", "vscode", "--policy", self.policy, "--approve-with", "elicitation",
                                 "--approve-with", "dialog", "--name", "files", "--", "npx")
        self.assertEqual(code, 0, err)
        args = json.loads(out[out.index("{"):out.index("\nIf the server")])["servers"]["files"]["args"]
        self.assertEqual([args[index + 1] for index, word in enumerate(args) if word == "--approve-with"],
                         ["elicitation", "dialog"])

    def test_an_entry_to_paste_says_who_is_asked_as_a_wrapped_configuration_does(self):
        def printed(*options):
            code, out, err = run_cli("wrap", "--client", "claude-code", "--policy", self.policy, *options,
                                     "--name", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github")
            self.assertEqual(code, 0, err)
            return out

        out = printed()  # the entry has no --approve-with, and the starter policy asks about every writing tool
        self.assertNotIn("--approve-with\",", out)
        self.assertIn("The policy's 'ask' rules are refused by the proxy unless it is started with an approver "
                      "(--approve-with): add --approve-with dialog to this command (or elicitation, or "
                      "command:PROGRAM).\n", out)
        out = printed("--approve-with", "elicitation", "--approve-with", "dialog")
        self.assertIn("The policy's 'ask' rules are asked about through elicitation, else dialog (--approve-with).\n",
                      out)
        self.assertNotIn("are refused by the proxy unless", out)
        out = printed("--approve-with", "dialog", "--monitor")
        self.assertIn("asked about through dialog (--approve-with), once the proxies run without --monitor: monitor "
                      "mode asks nobody.\n", out)
        self.policy.write_text(json.dumps({"tools": {"write_file": "allow"}}), encoding="utf-8")
        for options in ((), ("--approve-with", "dialog")):  # a policy that never asks: nothing to say
            with self.subTest(options=options):
                self.assertNotIn("'ask' rules", printed(*options))

    def test_doctor_clients_and_unwrap_know_an_entry_that_has_them(self):
        self.place({"mcpServers": {"files": {"command": sys.executable, "args": ["server.py"]}}})
        original = self.config.read_bytes()
        program = self.approver_program()
        code, _, err = self.wrap("--approve-with", "dialog", "--approve-with", f"command:{program}",
                                 "--approve-with", "elicitation", "--apply")
        self.assertEqual(code, 0, err)
        with mock.patch("agent_sentinel.cli_doctor.installed_version", return_value=__version__):
            code, out, err = run_cli("doctor", "--config", self.config, "--format", "json")
        (server,) = json.loads(out)["configs"][0]["servers"]
        findings = " | ".join(finding["text"] for finding in server["findings"])
        self.assertEqual(server["status"], "protected", findings)
        self.assertNotIn("is not one this version knows", findings)
        self.assertIn(f"asks a person through dialog, else command {program}, else elicitation", findings)
        _, out, _ = run_cli("clients")
        self.assertIn("1 server(s): 1 protected", out)
        code, out, err = run_cli("unwrap", "--client", "claude-desktop", "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.config.read_bytes(), original)

    def test_an_approver_program_inside_the_project_is_not_written_into_the_projects_configuration(self):
        # The agent's own tools can often write the project: doctor calls such an entry broken.
        mcp = self.write("project/.mcp.json", {"mcpServers": {"a": {"command": "npx", "args": ["x"]}}})
        before = mcp.read_bytes()
        inside = write_program(self.project, "print('approve')\n")
        code, out, err = run_cli("wrap", "--client", "claude-code", "--policy", self.policy,
                                 "--approve-with", f"command:{inside}", "--apply")
        self.assertEqual(code, 2, out)
        self.assertIn("is inside the project folder, where the agent's own tools may be able to rewrite it to approve "
                      "every call", err)
        self.assertEqual(mcp.read_bytes(), before)
        # One kept outside the project is written, and so is a dialog.
        outside = self.approver_program()
        code, _, err = run_cli("wrap", "--client", "claude-code", "--policy", self.policy,
                               "--approve-with", f"command:{outside}", "--approve-with", "dialog", "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.approvers("a", mcp)), 2)

    def test_an_entry_that_is_wrapped_already_keeps_its_own_way_and_wrap_says_so(self):
        self.place()
        self.assertEqual(self.wrap("--apply")[0], 0)  # as the quick start of 0.6.0 wrapped it: no approver
        wrapped = self.config.read_bytes()
        code, out, err = self.wrap("--approve-with", "dialog", "--apply")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"files\s+skipped: already wrapped; it has no --approve-with, so its 'ask' calls are "
                              r"refused: unwrap it, then wrap again with --approve-with")
        self.assertIn("Nothing to wrap.", out)
        self.assertEqual(self.config.read_bytes(), wrapped)
        # Unwrapped and wrapped again, it has one; and then wrap has nothing to say about it.
        self.assertEqual(run_cli("unwrap", "--client", "claude-desktop", "--apply")[0], 0)
        self.assertEqual(self.wrap("--approve-with", "dialog", "--apply")[0], 0)
        self.assertEqual(self.approvers(), ["dialog"])
        code, out, _ = self.wrap("--approve-with", "dialog")
        self.assertRegex(out, r"files\s+skipped: already wrapped\n")
        code, out, _ = self.wrap("--approve-with", "elicitation")
        self.assertRegex(out, r"files\s+skipped: already wrapped; it asks through dialog, not through elicitation: to "
                              r"change that, unwrap it, then wrap again")

    def test_a_dialog_that_cannot_ask_from_here_is_warned_about_and_still_written(self):
        self.place()
        with mock.patch("agent_sentinel.approvers.DialogApprover.unavailable", return_value="no display is set"):
            code, out, err = self.wrap("--approve-with", "dialog", "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("Warning: --approve-with dialog cannot ask on this machine, as this terminal sees it: no "
                      "display is set.", out)
        self.assertEqual(self.approvers(), ["dialog"])
        with mock.patch("agent_sentinel.approvers.DialogApprover.unavailable", return_value=None):
            _, out, _ = run_cli("wrap", "--client", "claude-desktop", "--policy", self.policy, "--approve-with",
                                "dialog", "--config", self.place(path=self.user / "other.json"))
        self.assertNotIn("cannot ask on this machine", out)

    def test_the_warning_is_the_one_doctor_gives_for_the_entry_written(self):
        self.place({"mcpServers": {"files": {"command": sys.executable, "args": ["server.py"]}}})
        why = "no zenity that only root could have put in place was found, so the dialog is not shown"
        with mock.patch("agent_sentinel.approvers.DialogApprover.unavailable", return_value=why), \
                mock.patch("agent_sentinel.cli_doctor.installed_version", return_value=__version__):
            code, out, err = self.wrap("--approve-with", "dialog", "--apply")
            self.assertEqual(code, 0, err)
            _, report, _ = run_cli("doctor", "--config", self.config, "--format", "json")
        (warning,) = [line for line in out.splitlines() if "cannot ask on this machine" in line]
        (server,) = json.loads(report)["configs"][0]["servers"]
        (finding,) = [found["text"] for found in server["findings"] if "cannot ask on this machine" in found["text"]]
        self.assertEqual(warning, f"Warning: {finding}.")


class NewEntriesWithheld(WrapTest):
    """wrap --new-entries withhold gives every server it wraps the proxy option, beside the pins file wrap gives."""

    def proxy_args(self, name):
        args = json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"][name]["args"]
        return args[:args.index("--")]

    def test_each_wrapped_server_gets_it_and_doctor_finds_the_entry_protected(self):
        self.place({"mcpServers": {"files": {"command": sys.executable, "args": ["server.py"]}}})
        code, out, err = self.wrap("--new-entries", "withhold", "--apply")
        self.assertEqual(code, 0, err)
        args = self.proxy_args("files")
        self.assertEqual(args[args.index("--new-entries") + 1], "withhold")
        self.assertIn("--pins", args)
        self.assertIn("held back until pins accept takes it (--new-entries withhold)", out)
        with mock.patch("agent_sentinel.cli_doctor.installed_version", return_value=__version__):
            _, report, _ = run_cli("doctor", "--config", self.config, "--format", "json")
        (server,) = json.loads(report)["configs"][0]["servers"]
        self.assertEqual(server["status"], "protected", server["findings"])

    def test_without_it_nothing_is_written_and_a_bad_value_is_refused(self):
        self.place()
        self.assertEqual(self.wrap("--apply")[0], 0)
        self.assertNotIn("--new-entries", self.proxy_args("files"))
        code, _, err = self.wrap("--new-entries", "sometimes")
        self.assertEqual(code, 2)
        self.assertIn("argument --new-entries", err)


class MethodsAndExtensionsLetThrough(WrapTest):
    """wrap --allow-method and --allow-extension give every server it wraps the proxy's options of those names,
    for a server that needs an MCP extension. Each one widens what passes, so doctor and clients name them."""

    SKILLS = "io.modelcontextprotocol/skills"
    OPTIONS = ("--allow-extension", SKILLS, "--allow-method", "skills/list", "--allow-method", "skills/get")

    def args_of(self, name="files"):
        return json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"][name]["args"]

    def given(self, option, name="files"):
        args = self.args_of(name)
        args = args[:args.index("--")]  # the proxy's own options: what follows is the server's command
        return [args[index + 1] for index, word in enumerate(args) if word == option]

    def test_each_wrapped_server_gets_them_before_the_server_command_in_the_order_given(self):
        self.place()
        code, out, err = self.wrap(*self.OPTIONS, "--apply")
        self.assertEqual(code, 0, err)
        for name in ("files", "github"):
            self.assertEqual(self.given("--allow-method", name), ["skills/list", "skills/get"])
            self.assertEqual(self.given("--allow-extension", name), [self.SKILLS])
        self.assertIn("Each wrapped server lets through 2 method(s) outside the MCP method table (--allow-method): "
                      "skills/list, skills/get", out)
        self.assertIn("and leaves 1 extension(s) the proxy does not implement in both sides' capabilities "
                      f"(--allow-extension): {self.SKILLS}", out)

    def test_without_the_options_none_is_written_and_nothing_is_said(self):
        self.place()
        code, out, err = self.wrap("--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.given("--allow-method") + self.given("--allow-extension"), [])
        self.assertNotIn("--allow-", out)

    def test_the_change_is_shown_and_written_only_with_apply(self):
        self.place()
        before = self.config.read_bytes()
        code, out, err = self.wrap(*self.OPTIONS)
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r'\+\s+"--allow-method",\n\+\s+"skills/list",')
        self.assertRegex(out, r'\+\s+"--allow-extension",\n\+\s+"io\.modelcontextprotocol/skills",')
        self.assertEqual(self.config.read_bytes(), before)

    def test_what_the_proxy_would_refuse_is_refused_here_and_nothing_is_written(self):
        self.place()
        before = self.config.read_bytes()
        too_many = [word for number in range(33) for word in ("--allow-method", f"x/m{number}")]
        for options, message in (
            (["--allow-method", "tasks/get"], "argument --allow-method: names a method of tasks"),
            (["--allow-method", "notifications/tasks/status"], "names a method of tasks"),
            (["--allow-method", "skills list"], "must be a method name such as skills/list"),
            (["--allow-method", "x" * 129], "must be a method name"),
            (["--allow-extension", "io.modelcontextprotocol/Tasks"], "names the tasks extension"),
            (["--allow-extension", "skills"], "argument --allow-extension: must be an extension identifier"),
            (too_many, "--allow-method is given 33 times; at most 32 are accepted"),
            # A method the table has needs no option; wrap once wrote it and called it "outside the table".
            (["--allow-method", "tools/call"], "--allow-method tools/call: the MCP method table already has this "
                                               "method, so it needs no option"),
            (["--allow-method", "skills/list", "--allow-method", "sampling/createMessage"],
             "--allow-method sampling/createMessage: the MCP method table already has"),
            (["--allow-method=initialize"], "the MCP method table already has"),
            (["--allow-method", "notifications/cancelled"], "the MCP method table already has"),
            ([word.replace("method", "extension").replace("x/", "io.x/") for word in too_many],
             "--allow-extension is given 33 times; at most 32 are accepted"),
        ):
            with self.subTest(options=options[:2]):
                code, out, err = self.wrap(*options, "--apply")
                self.assertEqual(code, 2, out)
                self.assertIn(message, err)
                self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_as_many_as_the_proxy_takes_are_written(self):
        self.place()
        options = [word for number in range(32) for word in ("--allow-method", f"x/m{number}")]
        code, _, err = self.wrap(*options, "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.given("--allow-method"), [f"x/m{number}" for number in range(32)])

    def test_an_entry_to_paste_gets_them_too(self):
        code, out, err = run_cli("wrap", "--client", "vscode", "--policy", self.policy, *self.OPTIONS,
                                 "--name", "files", "--", "npx")
        self.assertEqual(code, 0, err)
        args = json.loads(out[out.index("{"):out.index("\nIf the server")])["servers"]["files"]["args"]
        proxy_args = args[:args.index("--")]
        self.assertEqual([proxy_args[index + 1] for index, word in enumerate(proxy_args) if word == "--allow-method"],
                         ["skills/list", "skills/get"])
        self.assertEqual(proxy_args[proxy_args.index("--allow-extension") + 1], self.SKILLS)
        self.assertIn("The entry lets through 2 method(s) outside the MCP method table (--allow-method): "
                      "skills/list, skills/get", out)

    def test_doctor_clients_and_unwrap_know_an_entry_that_has_them(self):
        self.place({"mcpServers": {"files": {"command": sys.executable, "args": ["server.py"]}}})
        original = self.config.read_bytes()
        code, _, err = self.wrap(*self.OPTIONS, "--apply")
        self.assertEqual(code, 0, err)
        with mock.patch("agent_sentinel.cli_doctor.installed_version", return_value=__version__):
            code, out, err = run_cli("doctor", "--config", self.config, "--format", "json")
        (server,) = json.loads(out)["configs"][0]["servers"]
        findings = [(finding["level"], finding["text"]) for finding in server["findings"]]
        self.assertEqual(server["status"], "protected", findings)
        said = ("lets through 2 method(s) outside the MCP method table (--allow-method): skills/list, skills/get; "
                "and leaves 1 extension(s) the proxy does not implement in both sides' capabilities "
                f"(--allow-extension): {self.SKILLS}. Each gets only the checks every message gets")
        self.assertIn(("warn", said), findings)
        _, out, _ = run_cli("clients")
        self.assertIn("1 server(s): 1 protected", out)
        self.assertIn(f"files: warn: {said}", out)
        code, out, err = run_cli("unwrap", "--client", "claude-desktop", "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.config.read_bytes(), original)

    def test_doctor_and_clients_say_nothing_of_an_entry_without_them(self):
        self.place({"mcpServers": {"files": {"command": sys.executable, "args": ["server.py"]}}})
        self.assertEqual(self.wrap("--apply")[0], 0)
        with mock.patch("agent_sentinel.cli_doctor.installed_version", return_value=__version__):
            _, report, _ = run_cli("doctor", "--config", self.config, "--format", "json")
        _, listed, _ = run_cli("clients")
        self.assertNotIn("lets through", report + listed)
        self.assertNotIn("leaves", report + listed)

    def test_hostile_names_in_an_entry_are_shown_printable_and_bounded(self):
        # A hand-written entry: the proxy refuses these values, and what is shown of them is cleaned and cut.
        self.place({"mcpServers": {"files": {"command": sys.executable, "args": ["server.py"]}}})
        self.assertEqual(self.wrap("--apply")[0], 0)
        document = json.loads(self.config.read_text(encoding="utf-8"))
        args = document["mcpServers"]["files"]["args"]
        at = args.index("--")
        hostile = [word for number in range(200) for word in ("--allow-method", f"m{number}/\x1b[2J" + "a" * 5000)]
        document["mcpServers"]["files"]["args"] = [*args[:at], *hostile, *args[at:]]
        self.place(document)
        _, listed, _ = run_cli("clients")
        self.assertNotIn("\x1b", listed)
        (line,) = [line for line in listed.splitlines() if "lets through" in line]
        self.assertIn("lets through 200 method(s)", line)
        self.assertIn("... and 168 more", line)
        self.assertLess(len(line), 8000)

    def test_an_entry_that_is_wrapped_already_keeps_its_own_and_wrap_says_so(self):
        self.place()
        self.assertEqual(self.wrap("--apply")[0], 0)  # as 0.7.0 wrapped it: nothing let through
        wrapped = self.config.read_bytes()
        code, out, err = self.wrap(*self.OPTIONS, "--apply")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"files\s+skipped: already wrapped; it has no --allow-method or --allow-extension, so "
                              r"it lets none of these through: unwrap it, then wrap again with them")
        self.assertIn("Nothing to wrap.", out)
        self.assertEqual(self.config.read_bytes(), wrapped)
        # Unwrapped and wrapped again, it has them; and then wrap has nothing to say about it.
        self.assertEqual(run_cli("unwrap", "--client", "claude-desktop", "--apply")[0], 0)
        self.assertEqual(self.wrap(*self.OPTIONS, "--apply")[0], 0)
        code, out, _ = self.wrap(*self.OPTIONS)
        self.assertRegex(out, r"files\s+skipped: already wrapped\n")
        code, out, _ = self.wrap("--allow-method", "skills/list")
        self.assertRegex(out, r"files\s+skipped: already wrapped; it lets through other methods or extensions than "
                              r"this command names \(--allow-method, --allow-extension\): to change that, unwrap it, "
                              r"then wrap again")
        # A run that names none says nothing about what an entry has: doctor shows it.
        code, out, _ = self.wrap()
        self.assertRegex(out, r"files\s+skipped: already wrapped\n")

    def test_the_options_do_not_take_a_shortening_from_the_ones_that_were_there(self):
        self.place()
        code, _, err = self.wrap("--au", str(self.folder / "audit.jsonl"), "--ap")  # --audit and --apply, as in 0.5.0
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.backups()), 1)


class EntriesWrappedBeforeSessionGroups(WrapTest):
    """A configuration wrapped by 0.5.0 has no --session-group. wrap says so, and offers the option as a change
    to each such entry; --apply writes it after the usual backup, and nothing else of the entry changes."""

    def wrapped_as_0_5_0_did(self):
        self.place()
        self.assertEqual(self.wrap("--apply", "--no-session-group")[0], 0)  # what 0.5.0 wrote: no group
        for backup in self.backups():
            backup.unlink()
        return self.servers()

    def servers(self):
        return json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"]

    def with_group(self, entry, group="claude-desktop"):
        at = entry["args"].index("--")
        return dict(entry, args=[*entry["args"][:at], "--session-group", group, *entry["args"][at:]])

    def test_the_change_is_shown_and_nothing_is_written_without_apply(self):
        self.wrapped_as_0_5_0_did()
        before = self.config.read_bytes()
        code, out, err = self.wrap()
        self.assertEqual(code, 0, err)
        for name in ("files", "github"):
            self.assertRegex(out, name + r"\s+already wrapped, without a session group \(as versions before 0\.6 "
                                         r"wrapped\): --session-group claude-desktop will be added; nothing else of "
                                         r"the entry changes")
        self.assertIn("+++ files (given the session group)", out)
        self.assertRegex(out, r'\+\s+"--session-group",\n\+\s+"claude-desktop",')
        self.assertNotIn("skipped: already wrapped", out)
        self.assertIn("Nothing was changed. To make this change, run the same command with --apply.", out)
        self.assertNotIn(TOKEN, out + err)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_apply_adds_the_group_to_each_entry_and_touches_nothing_else(self):
        old = self.wrapped_as_0_5_0_did()
        original = self.config.read_bytes()
        code, out, err = self.wrap("--apply")
        self.assertEqual(code, 0, err)
        (backup,) = self.backups()
        self.assertEqual(backup.read_bytes(), original)
        self.assertIn("0 server(s) wrapped, 2 given the session group.", out)
        self.assertIn("The servers share their flow marks as session group 'claude-desktop'", out)
        new = self.servers()
        for name in ("files", "github"):
            self.assertEqual(new[name], self.with_group(old[name]))
            self.assertEqual(list(new[name]), list(old[name]))  # the keys, in their order
        for name in ("remote-api", "broken"):
            self.assertEqual(new[name], old[name])
        document = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(document["zUnknownSetting"], ORIGINAL["zUnknownSetting"])
        # the entries read back as wrapped, in the group, and doctor has nothing to say about groups
        code, out, _ = run_cli("doctor", "--config", self.config)
        self.assertNotIn("session-group", out)
        # run again: now there is nothing to do, and wrap says what is true
        code, out, err = self.wrap("--apply")
        self.assertRegex(out, r"files\s+skipped: already wrapped\n")
        self.assertIn("Nothing to wrap.", out)
        self.assertIn("The servers share their flow marks as session group 'claude-desktop'", out)
        self.assertEqual(self.servers(), new)

    def test_unwrap_gives_the_original_entries_back(self):
        self.wrapped_as_0_5_0_did()
        self.assertEqual(self.wrap("--apply")[0], 0)
        self.assertEqual(run_cli("unwrap", "--client", "claude-desktop", "--apply")[0], 0)
        self.assertEqual(self.servers(), ORIGINAL["mcpServers"])

    def test_without_a_group_nothing_is_offered_and_nothing_is_claimed(self):
        old = self.wrapped_as_0_5_0_did()
        code, out, err = self.wrap("--apply", "--no-session-group")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"files\s+skipped: already wrapped\n")
        self.assertIn("Nothing to wrap.", out)
        self.assertNotIn("share their flow marks", out)
        self.assertEqual(self.servers(), old)

    def test_a_new_server_is_wrapped_and_the_old_ones_join_its_group(self):
        old = self.wrapped_as_0_5_0_did()
        document = json.loads(self.config.read_text(encoding="utf-8"))
        document["mcpServers"]["notes"] = {"command": "npx", "args": ["-y", "notes-server@1.0.0"]}
        self.place(document)
        code, out, err = self.wrap("--apply", "--session-group", "work")
        self.assertEqual(code, 0, err)
        self.assertIn("1 server(s) wrapped, 2 given the session group.", out)
        new = self.servers()
        self.assertEqual(new["files"], self.with_group(old["files"], "work"))
        self.assertIn("--session-group", new["notes"]["args"])
        # only the servers asked for
        self.place(document)
        code, out, err = self.wrap("--apply", "--server", "files")
        self.assertIn("0 server(s) wrapped, 1 given the session group.", out)
        self.assertEqual(self.servers()["github"], old["github"])

    def test_an_entry_another_python_starts_is_left_alone_and_said_to_be_alone(self):
        old = self.wrapped_as_0_5_0_did()
        document = json.loads(self.config.read_text(encoding="utf-8"))
        other = "C:\\other\\python.exe" if sys.platform == "win32" else "/opt/other/bin/python3"
        for name in ("files", "github"):
            document["mcpServers"][name]["command"] = other  # perhaps an agent-sentinel that knows no groups
        unnamed = document["mcpServers"]["files"]["args"]
        self.place(document)
        code, out, err = self.wrap("--apply")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"files\s+skipped: already wrapped, without a session group, so its flow marks stay its "
                              r"own: it does not start the proxy with the Python that runs this command")
        self.assertIn("unwrap it, then wrap again", out)
        self.assertNotIn("share their flow marks", out)  # no entry is, or would be, in the group
        self.assertIn("Nothing to wrap.", out)
        self.assertEqual(self.servers(), document["mcpServers"])
        self.assertEqual(self.backups(), [])
        # an entry without --name cannot be given a group either: the proxy would refuse to start
        document["mcpServers"]["files"]["command"] = old["files"]["command"]
        at = unnamed.index("--name")
        del unnamed[at:at + 2]
        self.place(document)
        code, out, err = self.wrap("--apply")
        self.assertRegex(out, r"files\s+skipped: already wrapped, without a session group, so its flow marks stay its "
                              r"own: it has no --name")

    def test_an_entry_of_another_group_is_named(self):
        self.place()
        self.assertEqual(self.wrap("--apply", "--session-group", "other")[0], 0)
        code, out, err = self.wrap()
        self.assertRegex(out, r"files\s+skipped: already wrapped, in session group 'other' \(not 'claude-desktop'")
        self.assertNotIn("share their flow marks", out)


class RemoteServersThroughTheBridge(WrapTest):
    """wrap --bridge (bridge.py): a remote entry behind the proxy through mcp-remote, and back with unwrap."""

    SECRET = "Bearer ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    REMOTE = {
        "mcpServers": {
            "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2.4.0", "/work"]},
            "web": {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": SECRET}},
            "plain-http": {"url": "http://10.0.0.5:8080/mcp"},
            "with-a-key": {"url": "https://mcp.example.com/mcp", "disabled": True},
        },
    }

    def setUp(self):
        super().setUp()
        self.program_on_path("npx")  # looked up only, never started

    def servers(self, path=None):
        return json.loads((path or self.config).read_text(encoding="utf-8"))["mcpServers"]

    def doctor(self, path=None):
        with mock.patch("agent_sentinel.cli_doctor.installed_version", return_value=__version__):
            code, out, err = run_cli("doctor", "--config", path or self.config, "--format", "json")
        servers = {server["name"]: server for config in json.loads(out)["configs"] for server in config["servers"]}
        return code, servers, json.loads(out)

    def test_without_the_option_wrap_leaves_every_remote_entry_as_before(self):
        self.place(self.REMOTE)
        code, out, err = self.wrap("--apply")
        self.assertEqual(code, 0, err)
        for name in ("web", "plain-http", "with-a-key"):
            self.assertRegex(out, name + r"\s+skipped: a remote server; the proxy speaks stdio only, so it stays NOT "
                                         r"protected\n")
            self.assertEqual(self.servers()[name], self.REMOTE["mcpServers"][name])
        self.assertNotIn("bridge", out)

    def test_bridge_shows_then_writes_what_it_reads_with_certainty_and_says_why_it_leaves_the_rest(self):
        original = self.place(self.REMOTE).read_bytes()
        code, out, err = self.wrap("--bridge")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, rf"web\s+will be bridged \({bridge.SPEC}\) and wrapped, as --name web: "
                              r"https://mcp.example.com/mcp")
        self.assertRegex(out, r"plain-http\s+skipped: a remote server, not bridged: its address is http://, not "
                              r"https://.*--bridge-allow-http.*; it stays NOT protected")
        self.assertRegex(out, r"with-a-key\s+skipped: a remote server, not bridged: it has the key 'disabled'")
        self.assertIn("+++ web (bridged and wrapped)", out)
        self.assertIn(f"Remote servers are bridged with npx -y {bridge.SPEC}", out)
        self.assertIn("~/.mcp-auth", out)
        self.assertNotIn("ghp_", out + err)  # the header's value is never shown
        self.assertEqual(self.config.read_bytes(), original)
        code, out, err = self.wrap("--bridge", "--apply")
        self.assertEqual(code, 0, err)
        self.assertIn("2 server(s) wrapped (1 of them remote, through the bridge).", out)
        web = self.servers()["web"]
        self.assertEqual(list(web), ["command", "args", "env"])
        args = web["args"]
        self.assertEqual(args[args.index("--") + 1:], [
            "npx", "-y", bridge.SPEC, "https://mcp.example.com/mcp", "--transport", "http-first",
            "--header", "Authorization:${AGENT_SENTINEL_BRIDGE_HEADER_AUTHORIZATION}"])
        self.assertEqual(web["env"], {bridge.MARKER: "url headers",
                                      "AGENT_SENTINEL_BRIDGE_HEADER_AUTHORIZATION": self.SECRET})
        self.assertNotIn(self.SECRET, json.dumps(args))
        self.assertEqual(self.servers()["plain-http"], self.REMOTE["mcpServers"]["plain-http"])
        self.assertEqual(wrapping.status_of(web), "bridged")

    def test_unwrap_gives_back_the_remote_entry_exactly(self):
        original = self.place(self.REMOTE).read_bytes()
        self.assertEqual(self.wrap("--bridge", "--bridge-allow-http", "--apply")[0], 0)
        self.assertIn("--allow-http", self.servers()["plain-http"]["args"])
        code, out, err = run_cli("unwrap", "--client", "claude-desktop")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"web\s+will be the remote server https://mcp.example.com/mcp again, without the "
                              r"bridge: NOT protected")
        self.assertNotIn("ghp_", out + err)
        code, out, err = run_cli("unwrap", "--client", "claude-desktop", "--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.config.read_bytes(), original)  # the very same text
        self.assertIn("3 server(s) unwrapped", out)

    def test_every_editable_clients_remote_entry_is_bridged_or_left_alone_and_given_back(self):
        token = {"Authorization": self.SECRET}
        cases = (  # (client, the servers' key, the entry, bridged)
            ("cursor", "mcpServers", {"url": "https://a.example/mcp", "headers": token}, True),
            ("vscode", "servers", {"type": "http", "url": "https://a.example/mcp"}, True),
            ("vscode", "servers", {"type": "sse", "url": "https://a.example/sse", "headers": token}, False),
            ("claude-code", "mcpServers", {"type": "http", "url": "https://a.example/mcp"}, True),
            ("claude-code", "mcpServers", {"type": "http", "url": "https://a.example/mcp", "headers": token}, False),
            ("windsurf", "mcpServers", {"serverUrl": "https://a.example/mcp"}, True),
            ("windsurf", "mcpServers", {"serverUrl": "https://a.example/mcp", "headers": token}, False),
            ("claude-desktop", "mcpServers", {"type": "streamable-http", "url": "https://a.example/mcp"}, True),
        )
        for client, key, entry, expected in cases:
            with self.subTest(client=client, entry=entry):
                path = self.folder / f"{client}.json"
                path.write_text(json.dumps({key: {"remote": entry}}, indent=2), encoding="utf-8")
                original = path.read_bytes()
                extra = ["--config", str(path)]
                code, out, err = run_cli("wrap", "--client", client, *extra, "--policy", self.policy, "--bridge",
                                         "--apply")
                self.assertEqual(code, 0, err)
                written = json.loads(path.read_text(encoding="utf-8"))[key]["remote"]
                if not expected:
                    self.assertRegex(out, r"remote\s+skipped: a remote server, not bridged: it has \"headers\"")
                    self.assertEqual(path.read_bytes(), original)
                    continue
                self.assertEqual(wrapping.status_of(written), "bridged")
                self.assertEqual(written.get("type"), "stdio" if "type" in entry else None)
                self.assertEqual(run_cli("unwrap", "--client", client, *extra, "--apply")[0], 0)
                self.assertEqual(path.read_bytes(), original)

    def test_doctor_and_clients_say_protected_through_the_bridge_with_its_version_and_address(self):
        self.place(self.REMOTE)
        self.assertEqual(self.wrap("--bridge", "--apply")[0], 0)
        code, servers, report = self.doctor()
        self.assertEqual(servers["web"]["status"], "bridged")
        self.assertEqual(servers["web"]["bridge"], {"package": bridge.PACKAGE, "spec": bridge.SPEC,
                                                    "version": bridge.VERSION,
                                                    "address": "https://mcp.example.com/mcp", "protected": True})
        texts = [finding["text"] for finding in servers["web"]["findings"]]
        self.assertTrue(texts[0].startswith(f"protected, through the bridge {bridge.PACKAGE} {bridge.VERSION}: "
                                            "https://mcp.example.com/mcp"), texts)
        self.assertEqual(report["summary"]["bridged"], 1)
        self.assertEqual(report["summary"]["remote"], 2)
        self.assertIsNone(servers["files"]["bridge"])
        _, out, _ = run_cli("clients")
        self.assertIn("4 server(s): 1 protected, 1 protected through the bridge, 2 remote (NOT protected)", out)
        self.assertIn(f"web: ok: protected, through the bridge {bridge.PACKAGE} {bridge.VERSION}: "
                      "https://mcp.example.com/mcp", out)
        self.assertNotIn("ghp_", out)

    def test_a_bridge_changed_to_an_unpinned_or_vulnerable_version_is_not_protected_anywhere(self):
        self.place({"mcpServers": {"web": {"url": "https://mcp.example.com/mcp"}}})
        self.assertEqual(self.wrap("--bridge", "--apply")[0], 0)
        for spec, why in ((bridge.PACKAGE, "not pinned to an exact version"), (f"{bridge.PACKAGE}@0.1.15",
                                                                              "CVE-2025-6514")):
            with self.subTest(spec=spec):
                text = self.config.read_text(encoding="utf-8").replace(bridge.SPEC, spec)
                self.config.write_text(text, encoding="utf-8")
                code, servers, _ = self.doctor()
                self.assertEqual(code, 1)
                self.assertEqual(servers["web"]["status"], "broken")
                self.assertFalse(servers["web"]["bridge"]["protected"])
                self.assertIn(why, servers["web"]["findings"][0]["text"])
                self.assertTrue(servers["web"]["findings"][0]["text"].startswith("NOT protected: "))
                _, out, _ = run_cli("clients")
                self.assertIn("1 server(s): 1 broken", out)
                self.assertIn("web: fail: NOT protected:", out)
                self.config.write_text(text.replace(spec, bridge.SPEC), encoding="utf-8")

    def test_an_entry_changed_since_is_unwrapped_to_its_command_as_any_wrapped_entry_is(self):
        self.place({"mcpServers": {"web": {"url": "https://mcp.example.com/mcp"}}})
        self.assertEqual(self.wrap("--bridge", "--apply")[0], 0)
        text = self.config.read_text(encoding="utf-8").replace('"http-first"', '"http-first",\n "--debug"')
        self.config.write_text(text, encoding="utf-8")
        code, out, err = run_cli("unwrap", "--client", "claude-desktop", "--apply")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"web\s+will start npx -y mcp-remote@\S+ https://mcp.example.com/mcp --transport "
                              r"http-first --debug directly again: NOT protected \(it was bridged by wrap --bridge, "
                              r"but its server command has '--debug'")
        entry = self.servers()["web"]
        self.assertEqual(entry["command"], "npx")
        self.assertEqual(entry["env"], {bridge.MARKER: "url"})

    def test_a_bridged_entry_is_wrapped_already_and_the_options_need_their_place(self):
        self.place({"mcpServers": {"web": {"url": "https://mcp.example.com/mcp"}}})
        self.assertEqual(self.wrap("--bridge", "--apply")[0], 0)
        wrapped = self.config.read_bytes()
        code, out, _ = self.wrap("--bridge", "--apply")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"web\s+skipped: already wrapped")
        self.assertEqual(self.config.read_bytes(), wrapped)
        code, _, err = self.wrap("--bridge-allow-http")
        self.assertEqual(code, 2)
        self.assertIn("--bridge-allow-http goes with --bridge", err)
        code, _, err = run_cli("wrap", "--client", "codex", "--policy", self.policy, "--name", "w", "--bridge", "--",
                               "npx", "x")
        self.assertEqual(code, 2)
        self.assertIn("--bridge is for editing a configuration", err)

    def test_the_options_take_no_shortening_that_was_there_before(self):
        self.place({"mcpServers": {"web": {"url": "https://mcp.example.com/mcp"}}})
        code, _, err = self.wrap("--br")
        self.assertEqual(code, 2)
        self.assertIn("ambiguous", err)
        self.assertEqual(self.wrap("--bridge")[0], 0)


if __name__ == "__main__":
    unittest.main()
