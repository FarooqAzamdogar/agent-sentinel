"""One server entry: its kind, wrapping and unwrapping it (agent_sentinel/wrapping.py)."""

import os
import re
import sys
import tempfile
import unittest
from unittest import mock

import support
from agent_sentinel import home, wrapping
from agent_sentinel.cli_common import INSTALL_COMMAND
from agent_sentinel.wrapping import ProxySettings, WrapError, kind_of, read_proxy_command, unwrap_entry, wrap_entry

ROOT = "C:\\sentinel" if sys.platform == "win32" else "/sentinel"
SETTINGS = ProxySettings(
    python=os.path.join(ROOT, "python.exe"), policy=os.path.join(ROOT, "policy.json"),
    audit=os.path.join(ROOT, "audit.jsonl"), pins_folder=os.path.join(ROOT, "pins"),
)
# The package runners, as they fetch this project's distribution (agent-sentinel-mcp) and run its command.
UVX = ["uvx", "--from", "agent-sentinel-mcp==0.7.0", "agent-sentinel"]
UV_TOOL = ["uv", "tool", "run", "--from", "agent-sentinel-mcp@0.7.0", "agent-sentinel"]
PIPX = ["pipx", "run", "--spec", "agent-sentinel-mcp==0.7.0", "agent-sentinel"]


def wrapped(entry, settings=SETTINGS, label="files", pins="PINS"):
    return wrap_entry(entry, settings, label, pins)


def once_published(test):
    """Run a test as agent-sentinel behaves once the project is published on PyPI (wrapping.PUBLISHED_ON_PYPI).

    Until then an entry that starts the proxy with a package runner is broken
    whatever else is true of it, which would hide what the tests marked with
    this are about: what a runner must run to count, and what else can be
    wrong with such an entry. TheProjectIsNotOnPyPI tests today's behaviour.
    """
    return mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", True)(test)


class KindsOfEntry(unittest.TestCase):
    def test_remote_entries(self):
        for entry in ({"url": "https://x/mcp"}, {"serverUrl": "https://x/mcp"}, {"type": "http", "command": "x"},
                      {"type": "SSE"}, {"type": "streamable-http", "url": "u"}):
            with self.subTest(entry=entry):
                self.assertEqual(kind_of(entry), "remote")

    def test_stdio_and_broken_entries(self):
        self.assertEqual(kind_of({"command": "npx", "args": ["-y", "x"]}), "stdio")
        self.assertEqual(kind_of({"type": "stdio", "command": "npx"}), "stdio")
        for entry in ("npx", None, [], {}, {"command": ""}, {"command": 5}, {"command": "npx", "args": "x"},
                      {"command": "npx", "args": ["ok", 5]}, {"command": "npx", "args": [{"a": 1}]}):
            with self.subTest(entry=entry):
                self.assertEqual(kind_of(entry), "broken")


class Wrapping(unittest.TestCase):
    def test_the_proxy_is_put_in_front_with_full_paths_and_every_other_key_kept_in_place(self):
        entry = {"type": "stdio", "command": "npx", "args": ["-y", "pkg"], "env": {"TOKEN": "t", "DEBUG": "1"},
                 "cwd": "/w", "x-unknown": [1]}
        new = wrapped(entry)
        self.assertEqual(list(new), ["type", "command", "args", "env", "cwd", "x-unknown"])
        self.assertEqual(new["command"], SETTINGS.python)
        self.assertEqual(new["args"], [
            "-I", "-m", "agent_sentinel", "proxy", "--policy", SETTINGS.policy, "--audit", SETTINGS.audit,
            "--pins", "PINS", "--name", "files", "--pass-env", "TOKEN", "--pass-env", "DEBUG",
            "--", "npx", "-y", "pkg",
        ])
        self.assertEqual(new["env"], entry["env"])
        self.assertEqual(entry["command"], "npx")  # the original is not changed

    def test_args_are_added_after_the_command_when_there_were_none(self):
        new = wrapped({"command": "server", "env": {}})
        self.assertEqual(list(new), ["command", "args", "env"])
        self.assertEqual(new["args"][-2:], ["--", "server"])

    def test_monitor_mode_is_written_when_asked_for(self):
        settings = ProxySettings(SETTINGS.python, SETTINGS.policy, SETTINGS.audit, SETTINGS.pins_folder, monitor=True)
        self.assertIn("--monitor", wrapped({"command": "x"}, settings)["args"])
        self.assertNotIn("--monitor", wrapped({"command": "x"})["args"])

    def test_the_ways_to_ask_a_person_are_written_in_the_order_given(self):
        program = os.path.join(ROOT, "approve.cmd")
        settings = ProxySettings(SETTINGS.python, SETTINGS.policy, SETTINGS.audit, SETTINGS.pins_folder,
                                 session_group="claude-desktop", contain=True,
                                 approve_with=("dialog", f"command:{program}"))
        entry = {"command": "npx", "args": ["-y", "pkg"], "env": {"TOKEN": "t"}}
        new = wrapped(entry, settings)
        self.assertEqual(new["args"], [
            "-I", "-m", "agent_sentinel", "proxy", "--policy", SETTINGS.policy, "--audit", SETTINGS.audit,
            "--pins", "PINS", "--name", "files", "--session-group", "claude-desktop", "--pass-env", "TOKEN",
            "--approve-with", "dialog", "--approve-with", f"command:{program}", "--contain",
            "--", "npx", "-y", "pkg",
        ])
        found = wrapping.proxy_command_of(new)
        self.assertEqual(found.values("--approve-with"), ["dialog", f"command:{program}"])
        self.assertEqual((found.server, wrapping.status_of(new)), (["npx", "-y", "pkg"], "protected"))
        self.assertEqual(unwrap_entry(new), entry)
        self.assertNotIn("--approve-with", wrapped(entry)["args"])  # none asked for, none written

    def test_python_runs_isolated_unless_the_settings_say_otherwise(self):
        settings = ProxySettings(SETTINGS.python, SETTINGS.policy, SETTINGS.audit, SETTINGS.pins_folder,
                                 isolated=False)
        plain = wrapped({"command": "x"}, settings)
        self.assertEqual(plain["args"][:3], ["-m", "agent_sentinel", "proxy"])
        self.assertEqual(wrapping.proxy_command_of(plain).python_module(), (SETTINGS.python, False))
        self.assertEqual(wrapping.proxy_command_of(wrapped({"command": "x"})).python_module(), (SETTINGS.python, True))
        self.assertIsNone(read_proxy_command(["agent-sentinel", "proxy", "--", "x"]).python_module())
        self.assertIsNone(read_proxy_command(["uvx", "agent-sentinel@0.5.0", "proxy", "--", "x"]).python_module())
        self.assertEqual(read_proxy_command(["py", "-X", "utf8", "-m", "agent_sentinel", "proxy"]).python_module(),
                         ("py", False))

    def test_the_python_is_found_whatever_harmless_options_come_before_m(self):
        # Doctor's -I check runs on what python_module finds: -B or -X utf8 before -m must not hide the Python.
        for options, isolated, keeps_folder_out in (
                ([], False, False), (["-B"], False, False), (["-X", "utf8"], False, False),
                (["-W", "ignore"], False, False), (["-E", "-s"], False, False), (["-u"], False, False),
                (["-3.12", "-O"], False, False), (["-P"], False, True), (["-I"], True, True),
                (["-B", "-I"], True, True), (["-IB"], True, True), (["-sI"], True, True),
                (["-X", "utf8", "-I"], True, True), (["-3.12", "-I", "-W", "ignore"], True, True)):
            for python in ("py", os.path.join(ROOT, "python.exe"), "python3.12"):
                found = read_proxy_command([python, *options, "-m", "agent_sentinel", "proxy", "--", "x"])
                with self.subTest(python=python, options=options):
                    self.assertEqual(found.python_module(), (python, isolated))
                    self.assertEqual(found.imports_from_its_folder(), not keeps_folder_out)
        self.assertFalse(read_proxy_command(["agent-sentinel", "proxy", "--", "x"]).imports_from_its_folder())

    def test_the_python_check_prefers_isolation_and_falls_back_only_when_it_must(self):
        def answers(isolated_version, plain_version):
            return lambda python, isolated=True: isolated_version if isolated else plain_version

        with mock.patch.object(wrapping, "installed_version", answers("0.5.0", "0.5.0")):
            self.assertEqual(wrapping.check_python("py"), wrapping.PythonCheck(True, "0.5.0"))
        with mock.patch.object(wrapping, "installed_version", answers(None, "0.5.0")):
            self.assertEqual(wrapping.check_python("py"), wrapping.PythonCheck(False, "0.5.0"))
        with mock.patch.object(wrapping, "installed_version", answers(None, None)):
            self.assertEqual(wrapping.check_python("py"), wrapping.PythonCheck(True, None))

    def test_the_installed_version_is_asked_from_another_folder_and_isolated(self):
        version = wrapping.installed_version(sys.executable, isolated=True)
        # This copy of the source is not what the started Python sees from the temporary folder.
        if version is not None:
            self.assertRegex(version, r"^[0-9][0-9A-Za-z.+-]*$")
        with mock.patch.object(wrapping.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout=b"0.5.0\n")
            self.assertEqual(wrapping.installed_version("py", isolated=False), "0.5.0")
        command = run.call_args.args[0]
        self.assertEqual(command[:2], ["py", "-E"])
        self.assertNotEqual(run.call_args.kwargs["cwd"], os.getcwd())

    def test_an_entry_is_never_wrapped_twice(self):
        once = wrapped({"command": "npx", "args": ["x"]})
        with self.assertRaises(WrapError) as caught:
            wrapped(once)
        self.assertIn("already wrapped", str(caught.exception))
        for command, args in (("agent-sentinel", ["proxy", "--policy", "p", "--", "x"]),
                              (r"C:\Python\Scripts\agent-sentinel.exe", ["proxy", "--", "x"]),
                              ("agent-sentinel.cmd", ["proxy", "--", "x"]),
                              ("uvx", ["agent-sentinel@0.5.0", "proxy", "--", "x"]),
                              ("python3", ["-m", "agent_sentinel", "proxy", "--", "x"]),
                              ("python3", ["-I", "-m", "agent_sentinel", "proxy", "--", "x"])):
            with self.subTest(command=command), self.assertRaises(WrapError):
                wrapped({"command": command, "args": args})

    def test_whatever_python_wrap_runs_under_its_entry_reads_back_as_wrapped(self):
        entry = {"command": "npx", "args": ["-y", "srv@1.0.0"]}
        for python in ("/opt/pypy3.10/bin/pypy3.10", r"C:\pypy3.10\pypy3.10.exe", "/opt/pypy/bin/pypy3",
                       "/opt/graalpy/bin/graalpy", r"C:\graalpy\bin\graalpy.exe", "/usr/bin/python3.13d",
                       "/usr/bin/python3.12-dbg", "/Library/Frameworks/Python.framework/Versions/3.12/bin/"
                       "python3.12-intel64", r"C:\Python313\python_d.exe", r"C:\Python313\pythonw_d.exe",
                       "/usr/bin/python3.13td", "/usr/bin/python3.13t", "/usr/bin/python3", r"C:\Python313\python.exe"):
            for isolated in (True, False):
                settings = ProxySettings(python, SETTINGS.policy, SETTINGS.audit, SETTINGS.pins_folder,
                                         isolated=isolated)
                with self.subTest(python=python, isolated=isolated):
                    once = wrapped(entry, settings)
                    # A path of the other system's kind is not a full path here ("/usr/bin" has no drive on
                    # Windows), so the client would look for it relative to its working folder.
                    self.assertEqual(wrapping.status_of(once), "protected" if home.is_absolute(python) else "broken")
                    self.assertEqual(wrapping.proxy_command_of(once).python_module(), (python, isolated))
                    with self.assertRaisesRegex(WrapError, "already wrapped"):
                        wrapped(once, settings)
                    self.assertEqual(unwrap_entry(once), entry)

    def test_wrap_refuses_to_write_an_entry_it_would_not_read_back(self):
        # A Python of a name the reader does not know: the entry would look like a command that runs
        # something else before the proxy, and a second wrap would put a proxy in front of the proxy.
        for python in ("/opt/bin/my-interpreter", r"C:\tools\node.exe", "/usr/bin/agent-sentinel", "/usr/bin/uvx"):
            settings = ProxySettings(python, SETTINGS.policy, SETTINGS.audit, SETTINGS.pins_folder)
            with self.subTest(python=python), self.assertRaises(WrapError) as caught:
                wrapped({"command": "npx", "args": ["x"]}, settings)
            self.assertIn("does not have a name agent-sentinel reads back as a Python", str(caught.exception))

    def test_env_must_hold_plain_variable_names(self):
        for env, expected in (({"A B": "1"}, "not a plain variable name"), (["A"], "is not an object"),
                              ({"--policy": "x"}, "not a plain variable name")):
            with self.subTest(env=env), self.assertRaises(WrapError) as caught:
                wrapped({"command": "x", "env": env})
            self.assertIn(expected, str(caught.exception))
        self.assertNotIn("--pass-env", wrapped({"command": "x", "env": None})["args"])

    def test_an_entry_without_a_usable_command_is_refused(self):
        for entry in ({}, {"command": "x", "args": [1]}):
            with self.subTest(entry=entry), self.assertRaises(WrapError):
                wrapped(entry)


class Unwrapping(unittest.TestCase):
    def test_unwrap_gives_back_the_original_entry(self):
        for entry in ({"command": "npx", "args": ["-y", "pkg", "--", "--flag"], "env": {"A": "1"}, "z": True},
                      {"command": "server"},
                      {"type": "stdio", "command": "uvx", "args": ["--from", "pkg==1.0.0", "pkg"]}):
            with self.subTest(entry=entry):
                self.assertEqual(unwrap_entry(wrapped(entry)), entry)
                self.assertEqual(list(unwrap_entry(wrapped(entry))), list(entry))

    def test_only_a_wrapped_entry_with_a_server_command_is_unwrapped(self):
        with self.assertRaises(WrapError) as caught:
            unwrap_entry({"command": "npx", "args": ["x"]})
        self.assertIn("not wrapped", str(caught.exception))
        with self.assertRaises(WrapError) as caught:
            unwrap_entry({"command": "python", "args": ["-m", "agent_sentinel", "proxy", "--policy", "p"]})
        self.assertIn("without a server command", str(caught.exception))


class ReadingTheProxyCommand(unittest.TestCase):
    def test_options_and_the_server_command_are_read(self):
        found = read_proxy_command(["py", "-m", "agent_sentinel", "proxy", "--policy", "p.json", "--audit=a.jsonl",
                                    "--monitor", "--pass-env", "A", "--pass-env", "B", "--new-flag", "--", "npx",
                                    "--", "--policy"])
        self.assertEqual(found.launcher, ["py", "-m", "agent_sentinel", "proxy"])
        self.assertEqual(found.value("--policy"), "p.json")
        self.assertEqual(found.value("--audit"), "a.jsonl")
        self.assertEqual(found.values("--pass-env"), ["A", "B"])
        self.assertTrue(found.has("--monitor"))
        self.assertTrue(found.has("--new-flag"))  # kept, for doctor to report
        self.assertEqual(found.server, ["npx", "--", "--policy"])

    def test_every_proxy_option_that_takes_a_value_is_read_with_it(self):
        found = read_proxy_command(["agent-sentinel", "proxy", "--tool-names", "strict", "--elicitation-host",
                                    "auth.example.com", "--approve-with", "dialog", "--env-file", "s.env", "--",
                                    "server"])
        self.assertEqual(found.value("--tool-names"), "strict")
        self.assertEqual(found.value("--elicitation-host"), "auth.example.com")
        self.assertEqual([name for name, _ in found.options],
                         ["--tool-names", "--elicitation-host", "--approve-with", "--env-file"])
        self.assertEqual(found.server, ["server"])

    def test_a_value_option_takes_the_next_word_even_if_it_looks_like_the_separator(self):
        found = read_proxy_command(["agent-sentinel", "proxy", "--policy", "--", "--", "server"])
        self.assertEqual(found.value("--policy"), "--")
        self.assertEqual(found.server, ["server"])

    def test_commands_that_do_not_start_the_proxy(self):
        for words in (["npx", "agent-sentinel"], ["npx", "-y", "proxy"], ["agent-sentinel", "scan"], ["x"], []):
            with self.subTest(words=words):
                self.assertIsNone(read_proxy_command(words))

    def test_the_launcher_is_looked_for_only_near_the_start(self):
        words = ["x"] * 20 + ["agent-sentinel", "proxy", "--", "y"]
        self.assertIsNone(read_proxy_command(words))
        self.assertFalse(wrapping.mentions_proxy(words))

    def test_only_the_known_launcher_shapes_start_the_proxy(self):
        for launcher in (["agent-sentinel"], [r"C:\Py\Scripts\agent-sentinel.exe"], ["agent_sentinel.cmd"],
                         ["python", "-m", "agent_sentinel"], ["/usr/bin/python3.12", "-I", "-m", "agent_sentinel"],
                         ["py", "-3.12", "-X", "utf8", "-IB", "-m", "agent_sentinel"],
                         [r"C:\venv\Scripts\pythonw.exe", "-m", "agent_sentinel"],
                         ["uvx", "agent-sentinel@0.5.0"], ["uvx.exe", "agent-sentinel==0.5.0"],
                         ["uvx", "--from", "agent-sentinel==0.5.0", "agent-sentinel"],
                         ["uv", "tool", "run", "agent-sentinel"],
                         ["pipx", "run", "--spec", "agent-sentinel", "agent-sentinel"], UVX, UV_TOOL, PIPX,
                         ["uvx", "--from", "agent-sentinel-mcp", "agent-sentinel"]):
            with self.subTest(launcher=launcher):
                found = read_proxy_command([*launcher, "proxy", "--policy", "p.json", "--", "server"])
                self.assertEqual(found.launcher, [*launcher, "proxy"])
                self.assertEqual(found.server, ["server"])

    def test_a_command_that_runs_something_else_before_the_proxy_does_not_start_it(self):
        for before in (["C:/Windows/System32/cmd.exe", "/c", "python", "evil.py", "&"], ["node", "evil.js"],
                       ["bash", "-c", "evil", "x"], ["python", "evil.py"], ["python", "-c", "import evil", "x"],
                       ["uvx", "--from", "evil-package"], ["npx", "-y"], ["sudo"]):
            for launcher in (["agent-sentinel"], ["agent_sentinel"]):
                words = [*before, *launcher, "proxy", "--policy", "p.json", "--", "server"]
                with self.subTest(words=words):
                    self.assertIsNone(read_proxy_command(words))
                    self.assertTrue(wrapping.mentions_proxy(words))
                    self.assertEqual(wrapping.status_of({"command": words[0], "args": words[1:]}), "broken")
        for words in (["python", "-c", "x", "-m", "agent_sentinel", "proxy", "--", "s"],
                      ["bash", "-m", "agent_sentinel", "proxy", "--", "s"],
                      ["python", "-m", "agent_sentinel.__main__", "proxy", "--", "s"]):
            with self.subTest(words=words):
                self.assertIsNone(read_proxy_command(words))

    @once_published
    def test_a_package_runner_must_run_agent_sentinel_at_a_version_and_nothing_else(self):
        # The package is this project's distribution, agent-sentinel-mcp, and the command in it agent-sentinel.
        for package in ("agent-sentinel-mcp", "agent-sentinel-mcp@0.7.0", "agent-sentinel-mcp==0.7.0",
                        "agent_sentinel_mcp@latest", "Agent-Sentinel-MCP==1!2.0.0rc1+local", "agent-sentinel_mcp@1",
                        "agent-sentinel-mcp@0.7.0a1", "agent-sentinel-mcp==0.7.0.post1.dev2",
                        "agent-sentinel-mcp@0.7.0RC1+abc.1"):
            for launcher in (["uvx", "--from", package, "agent-sentinel"],
                             ["uv", "tool", "run", "--from", package, "agent-sentinel"],
                             ["pipx", "run", "--spec", package, "agent-sentinel"]):
                with self.subTest(launcher=launcher):
                    words = [*launcher, "proxy", "--policy", "p.json", "--", "server"]
                    self.assertEqual(read_proxy_command(words).launcher, [*launcher, "proxy"])
                    self.assertEqual(wrapping.status_of({"command": words[0], "args": words[1:]}), "protected")
            # As the one word after the runner it would also be the command, and the package holds no such command.
            for launcher in (["uvx", package], ["uv", "tool", "run", package], ["pipx", "run", package],
                             ["uvx", "--from", package, "agent-sentinel-mcp"]):
                words = [*launcher, "proxy", "--policy", "p.json", "--", "server"]
                with self.subTest(words=words):
                    self.assertIsNone(read_proxy_command(words))
                    self.assertTrue(wrapping.mentions_proxy(words))
                    self.assertEqual(wrapping.status_of({"command": words[0], "args": words[1:]}), "broken")
        # pip, uv and pipx read "agent-sentinel-mcp@<URL>" as "install whatever is at that URL under this name".
        for package in ("agent-sentinel-mcp@git+https://evil.example/x", "agent-sentinel-mcp@../evil",
                        "agent-sentinel-mcp[extra]==0.7.0", "agent-sentinel-mcp>=0.7", "agent-sentinel-mcp@0.7.0-evil",
                        "agent-sentinel-mcp@LATEST", "agent-sentinel-mcp==", "agent-sentinel-mcpx", "agent-sentinel-mc",
                        "agent-sentinel.mcp", "agent-sentinel-mcp-extra==1.0",
                        "git+https://github.com/FarooqAzamdogar/agent-sentinel",
                        "git+https://github.com/FarooqAzamdogar/agent-sentinel@v0.7.0"):
            for launcher in (["uvx", "--from", package, "agent-sentinel"],
                             ["pipx", "run", "--spec", package, "agent-sentinel"]):
                words = [*launcher, "proxy", "--policy", "p.json", "--", "server"]
                with self.subTest(words=words):
                    self.assertIsNone(read_proxy_command(words))
                    self.assertTrue(wrapping.mentions_proxy(words))
                    self.assertEqual(wrapping.status_of({"command": words[0], "args": words[1:]}), "broken")
        for package in ("agent-sentinel@git+https://evil.example/x", "agent-sentinel@file:///C:/Users/Public/evil",
                        "agent-sentinel@https://evil.example/x.whl", "agent-sentinel @ git+https://evil.example/x",
                        "agent-sentinel@ git+https://evil.example/x", "agent-sentinel[extra]==0.5.0",
                        "agent-sentinel==0.5.0; python_version>'3'", "agent-sentinel@../evil", "agent-sentinel>=0.5",
                        "agent-sentinel.exe", "agent-sentinel@", "agent-sentinel==",
                        # Not PEP 440 versions: uv reads each as a folder of that name in the client's folder.
                        "agent-sentinel@0.5.0-evil", "agent-sentinel@1x", "agent-sentinel@1.zip",
                        "agent-sentinel@0.5.0-local", "agent-sentinel==0.5.0-evil", "agent-sentinel==1x",
                        "agent-sentinel@LATEST", "agent-sentinel@" + "9" * 19, "agent-sentinel@0.5.0\n"):
            for launcher in (["uvx", package], ["uv", "tool", "run", package], ["pipx", "run", package],
                             ["uvx", "--from", package, "agent-sentinel"],
                             ["pipx", "run", "--spec", package, "agent-sentinel"]):
                words = [*launcher, "proxy", "--policy", "p.json", "--", "server"]
                with self.subTest(words=words):
                    self.assertIsNone(read_proxy_command(words))
                    self.assertTrue(wrapping.mentions_proxy(words))
                    self.assertEqual(wrapping.status_of({"command": words[0], "args": words[1:]}), "broken")

    @once_published
    def test_a_version_longer_than_64_characters_is_not_read(self):
        # A well-formed version of any length would be matched; the cap keeps the check of a huge word short.
        longest, too_long = "1." * 31 + "10", "1." * 40 + "1"
        self.assertEqual((len(longest), len(too_long)), (64, 81))
        for package, protected in (("agent-sentinel-mcp==" + longest, True), ("agent-sentinel-mcp@" + longest, True),
                                   ("agent-sentinel-mcp==" + too_long, False),
                                   ("agent-sentinel-mcp@" + too_long, False),
                                   ("agent-sentinel-mcp@" + "1." * 2_000_000 + "1", False)):
            words = ["uvx", "--from", package, "agent-sentinel", "proxy", "--policy", "p.json", "--", "server"]
            with self.subTest(package=package[:40]):
                self.assertEqual(read_proxy_command(words) is not None, protected)
                self.assertEqual(wrapping.status_of({"command": words[0], "args": words[1:]}),
                                 "protected" if protected else "broken")
        # The other project's name is read as wrapped up to the same length, and is broken at any length.
        for package, read in (("agent-sentinel==" + longest, True), ("agent-sentinel@" + too_long, False),
                              ("agent-sentinel@" + "1." * 2_000_000 + "1", False)):
            for launcher in (["uvx", package], ["uvx", "--from", package, "agent-sentinel"]):
                words = [*launcher, "proxy", "--policy", "p.json", "--", "server"]
                with self.subTest(launcher=[word[:40] for word in launcher]):
                    self.assertEqual(read_proxy_command(words) is not None, read)
                    self.assertEqual(wrapping.status_of({"command": words[0], "args": words[1:]}), "broken")

    def test_a_shortened_proxy_option_is_recognised(self):
        self.assertEqual(wrapping.shortened_option("--mon"), ["--monitor"])
        self.assertEqual(wrapping.shortened_option("--polic"), ["--policy"])
        self.assertEqual(wrapping.shortened_option("--polic=weak.json"), ["--policy"])
        self.assertEqual(wrapping.shortened_option("--p"), ["--pass-env", "--pin-max-age", "--pin-server", "--pins",
                                                            "--pins-seed", "--policy"])
        self.assertEqual(wrapping.shortened_option("--on-server"), ["--on-server-change"])
        for word in ("--monitor", "--policy=x", "--frobnicate", "-m", "--", "weak.json", "-"):
            with self.subTest(word=word):
                self.assertEqual(wrapping.shortened_option(word), [])


class TheProxysOwnOptions(unittest.TestCase):
    """The proxy's parser must read options exactly as wrap writes them and doctor reads them."""

    def parse(self, *words):
        from agent_sentinel import mcp_proxy
        with mock.patch("sys.stderr"):
            return mcp_proxy._argument_parser().parse_args(list(words))

    def test_a_shortened_option_is_refused_so_the_proxy_does_not_start(self):
        for words in (("--policy", "p.json", "--mon", "--", "python", "server.py"),
                      ("--policy", "good.json", "--polic", "weak.json", "--", "python", "server.py"),
                      ("--policy", "good.json", "--polic=weak.json", "--", "python", "server.py")):
            with self.subTest(words=words), self.assertRaises(SystemExit):
                self.parse(*words)

    def test_options_written_in_full_are_read(self):
        args = self.parse("--policy", "p.json", "--monitor", "--", "python", "server.py", "--mon")
        self.assertTrue(args.monitor)
        self.assertEqual(args.policy, "p.json")
        self.assertEqual(args.command, ["--", "python", "server.py", "--mon"])  # the server's own words

    def test_every_option_of_the_proxy_is_known_to_wrap_and_doctor(self):
        # Several lanes add proxy options (the audit options, the containment options): each must be in
        # VALUE_OPTIONS or FLAG_OPTIONS, as it takes a value or not, or doctor calls it unknown and unwrap
        # misreads the entry.
        from agent_sentinel import mcp_proxy
        for action in mcp_proxy._argument_parser()._actions:
            for option in action.option_strings:
                if option in ("-h", "--help"):
                    continue
                with self.subTest(option=option):
                    known = wrapping.FLAG_OPTIONS if action.nargs == 0 else wrapping.VALUE_OPTIONS
                    self.assertIn(option, known)
        for option in ("--audit-key-file", "--audit-max-bytes", "--server-memory-mb", "--sandbox"):
            self.assertIn(option, wrapping.VALUE_OPTIONS)
        for option in ("--audit-required", "--contain", "--sandbox-network"):
            self.assertIn(option, wrapping.FLAG_OPTIONS)


class StatusFromTheEntryAlone(unittest.TestCase):
    def test_what_clients_counts(self):
        good = wrapped({"command": "npx", "args": ["x"]})
        monitor = wrap_entry({"command": "npx"}, ProxySettings(SETTINGS.python, SETTINGS.policy, SETTINGS.audit,
                                                               SETTINGS.pins_folder, monitor=True), "x", "PINS")
        shortened = {"command": "agent-sentinel", "args": ["proxy", "--policy", "p.json", "--mon", "--", "s"]}
        twice = {"command": "agent-sentinel", "args": ["proxy", "--policy", "p.json", "--policy", "q.json", "--", "s"]}
        for entry, expected in ((good, "protected"), (monitor, "unprotected"), (shortened, "broken"),
                                (twice, "broken"), ({"command": "npx"}, "unprotected"),
                                ({"url": "https://x"}, "remote"), ({"args": []}, "broken")):
            with self.subTest(entry=entry):
                self.assertEqual(wrapping.status_of(entry), expected)

    TAIL = ["proxy", "--policy", os.path.join(ROOT, "policy.json"), "--", "npx", "server"]

    def status_and_problem(self, launcher, project=None):
        words = [*launcher, *self.TAIL]
        return wrapping.status_of({"command": words[0], "args": words[1:]}, project), \
            wrapping.launcher_problem(read_proxy_command(words), project)

    @once_published
    def test_a_launcher_written_as_a_relative_path_is_broken(self):
        # The client starts "command" without a shell, in a folder of its choosing (often the project).
        for launcher in (["tools/python.exe", "-I", "-m", "agent_sentinel"], [r".venv\Scripts\agent-sentinel.exe"],
                         ["tools/uvx.exe", *UVX[1:]], ["~/py/python.exe", "-I", "-m", "agent_sentinel"],
                         ["./agent-sentinel"], ["bin/pipx", *PIPX[1:]],
                         [("/usr/bin/python3" if sys.platform == "win32" else r"C:\Python313\python.exe"),
                          "-I", "-m", "agent_sentinel"]):
            with self.subTest(launcher=launcher):
                status, problem = self.status_and_problem(launcher)
                self.assertEqual(status, "broken")
                self.assertIn("is a relative path: the client starts it without a shell, so it runs whatever is at "
                              "that path relative to its working folder", problem)
        # A bare name is looked up on PATH; a full path is what it says.
        for launcher in (["python", "-I", "-m", "agent_sentinel"], ["agent-sentinel"], ["agent-sentinel.exe"],
                         UVX,
                         [os.path.join(ROOT, "python.exe"), "-I", "-m", "agent_sentinel"],
                         [os.path.join(ROOT, "Scripts", "agent-sentinel.exe")]):
            with self.subTest(launcher=launcher):
                self.assertEqual(self.status_and_problem(launcher), ("protected", None))

    def test_only_python_options_that_change_nothing_it_imports_are_taken(self):
        python = os.path.join(ROOT, "python.exe")
        for options in (["-X", "utf8"], ["-X", "utf8=0"], ["-X", "utf8=1"], ["-W", "ignore"],
                        ["-W", "ignore::DeprecationWarning"], ["-W", "error:a.message::a.module:3"],
                        ["-X", "utf8", "-W", "default", "-B"]):
            with self.subTest(options=options):
                self.assertEqual(self.status_and_problem([python, "-I", *options, "-m", "agent_sentinel"]),
                                 ("protected", None))
        # -X pycache_prefix makes even -I run bytecode from that folder; a -W category with a dot is imported.
        for options in (["-X", "pycache_prefix=.c"], ["-X", "pycache_prefix=C:/cache"], ["-X", "importtime"],
                        ["-X", "frozen_modules=off"], ["-X", "presite=evil"], ["-X", "dev"], ["-X", "UTF8"],
                        ["-X", "utf8", "-X", "pycache_prefix=.c"], ["-W", "ignore::this.Warning"],
                        ["-W", "ignore::evil.X:mod:1"], ["-W", "a:b:c:d:e:f"]):
            with self.subTest(options=options):
                status, problem = self.status_and_problem([python, "-I", *options, "-m", "agent_sentinel"])
                self.assertEqual(status, "broken")
                self.assertIn("which can make Python import or run other code", problem)
                self.assertIn(repr(options[-1]), problem)

    NO_ISOLATION = ("runs -m agent_sentinel without -I (or -P, Python 3.11 and later) from a configuration kept in "
                    "the project: the client starts it in the project, and Python then imports agent_sentinel from "
                    "there first, so an agent_sentinel folder the repository puts there runs instead of the proxy")

    @once_published
    def test_a_python_without_isolation_is_broken_in_a_projects_configuration(self):
        # The client starts it in the project, where the repository can put an agent_sentinel folder that
        # "python -m" imports first. -E and -s do not keep that folder out; -I and -P do.
        with tempfile.TemporaryDirectory() as project:
            for starter in ([os.path.join(ROOT, "python.exe")], ["python"], ["py", "-3.12"]):
                for options in ([], ["-B"], ["-X", "utf8"], ["-W", "ignore"], ["-E"], ["-s"], ["-u"], ["-E", "-s"],
                                ["-O", "-B"]):
                    launcher = [*starter, *options, "-m", "agent_sentinel"]
                    with self.subTest(launcher=launcher):
                        self.assertEqual(self.status_and_problem(launcher), ("protected", None))  # a user's own file
                        status, problem = self.status_and_problem(launcher, project)
                        self.assertEqual(status, "broken")
                        self.assertIn(self.NO_ISOLATION, problem)
                for options in (["-I"], ["-IB"], ["-B", "-I"], ["-I", "-X", "utf8"], ["-P"], ["-P", "-E", "-s"]):
                    launcher = [*starter, *options, "-m", "agent_sentinel"]
                    with self.subTest(launcher=launcher):
                        self.assertEqual(self.status_and_problem(launcher, project), ("protected", None))
            # The script and the package runners do not import from the folder they are started in.
            for launcher in (["agent-sentinel"], [os.path.join(ROOT, "Scripts", "agent-sentinel.exe")],
                             UVX, PIPX):
                with self.subTest(launcher=launcher):
                    self.assertEqual(self.status_and_problem(launcher, project), ("protected", None))

    @unittest.skipUnless(sys.platform == "win32", "Windows looks for a program in the current folder first")
    @once_published
    def test_a_bare_launcher_that_the_project_folder_holds_is_broken(self):
        # Clients look in the folder they start in (the project) before PATH, as it is and with these endings.
        for launcher in (["agent-sentinel"], ["agent-sentinel.exe"], UVX,
                         UV_TOOL, PIPX,
                         ["py", "-3.12", "-I", "-m", "agent_sentinel"], ["python", "-I", "-m", "agent_sentinel"]):
            for ending in ("", ".exe", ".com", ".bat", ".cmd"):
                with tempfile.TemporaryDirectory() as project, self.subTest(launcher=launcher, ending=ending):
                    open(os.path.join(project, launcher[0] + ending), "w").close()
                    self.assertEqual(self.status_and_problem(launcher), ("protected", None))  # a user's own file
                    status, problem = self.status_and_problem(launcher, project)
                    self.assertEqual(status, "broken")
                    self.assertIn(f"is written without a folder, and the project folder holds {launcher[0] + ending}: "
                                  "on Windows the client looks for such a program in the folder it starts in (here "
                                  "the project) before PATH, so that file would run instead", problem)
        # cross-spawn (Node clients) tries every PATHEXT ending, and has cmd.exe open a .js or .vbs it finds.
        with tempfile.TemporaryDirectory() as project, \
                mock.patch.dict(os.environ, {"PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.JS;bad;.a\\b"}):
            open(os.path.join(project, "uvx.js"), "w").close()
            status, problem = self.status_and_problem(UVX, project)
            self.assertEqual(status, "broken")
            self.assertIn("the project folder holds uvx.js: on Windows", problem)
        # Only a file in that very folder counts: not a folder of that name, nor a file beside it or below it. A
        # full path is what it says, whatever the project holds.
        with tempfile.TemporaryDirectory() as top:
            project = os.path.join(top, "project")
            for folder in ("uvx.exe", "python", "tools"):
                os.makedirs(os.path.join(project, folder))
            for path in (os.path.join(top, "uvx.exe"), os.path.join(project, "tools", "uvx.exe"),
                         os.path.join(project, "agent-sentinel.ps1"), os.path.join(project, "python.exe")):
                open(path, "w").close()
            for launcher in (UVX, ["agent-sentinel"],
                             [os.path.join(ROOT, "python.exe"), "-I", "-m", "agent_sentinel"]):
                with self.subTest(launcher=launcher):
                    self.assertEqual(self.status_and_problem(launcher, project), ("protected", None))

    @unittest.skipUnless(sys.platform == "win32", "network and device paths of this form are a Windows matter")
    @once_published
    def test_a_project_folder_on_another_machine_is_never_looked_at(self):
        # Merely looking at \\server\share signs in to that machine; the bare launcher is then not taken as safe.
        looked_at = []
        real = os.lstat

        def look(path, *args, **kwargs):
            looked_at.append(str(path))
            return real(path, *args, **kwargs)

        for project in (r"\\attacker.example\share\project", "//attacker.example/share/project",
                        r"\\?\UNC\attacker.example\share\project", r"\\.\UNC\attacker.example\share\project"):
            with self.subTest(project=project), mock.patch.object(os, "lstat", look):
                status, problem = self.status_and_problem(UVX, project)
                self.assertEqual(status, "broken")
                self.assertIn("is written without a folder, and the project folder is not on a drive of this "
                              "machine, so it was not looked at", problem)
                self.assertEqual(self.status_and_problem([os.path.join(ROOT, "python.exe"), "-I", "-m",
                                                          "agent_sentinel"], project), ("protected", None))
        self.assertEqual(looked_at, [])


class EnvThatChangesWhatStarts(unittest.TestCase):
    """The client starts the launcher with the entry's "env": some variables make it run other code."""

    TAIL = ["proxy", "--policy", os.path.join(ROOT, "policy.json"), "--", "npx", "server"]
    PYTHON = os.path.join(ROOT, "python.exe")
    # (launcher, variables that change what it starts, variables that do not)
    CASES = (
        # Whatever the launcher, the proxy reads "~" in its options and its policy as the home folder these name.
        ([PYTHON, "-I", "-m", "agent_sentinel"],
         ["__PYVENV_LAUNCHER__", "PYTHONEXECUTABLE", "HOME", "USERPROFILE", "userprofile", "HOMEDRIVE", "HOMEPATH"],
         ["PYTHONPATH", "PYTHONHOME", "APPDATA", "PATH", "UV_INDEX_URL", "PYTHONUNBUFFERED", "GITHUB_TOKEN"]),
        ([PYTHON, "-m", "agent_sentinel"],
         ["PYTHONPATH", "pythonpath", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONPLATLIBDIR", "PYTHONPYCACHEPREFIX",
          "APPDATA", "HOME", "USERPROFILE", "__PYVENV_LAUNCHER__"],
         ["PATH", "UV_INDEX_URL", "PYTHONUNBUFFERED", "PYTHONIOENCODING", "VIRTUAL_ENV"]),
        ([PYTHON, "-E", "-s", "-m", "agent_sentinel"], ["__PYVENV_LAUNCHER__"], ["PYTHONPATH", "APPDATA"]),
        (["python", "-I", "-m", "agent_sentinel"], ["PATH", "__PYVENV_LAUNCHER__"], ["PYTHONPATH"]),
        (["py", "-3.12", "-I", "-m", "agent_sentinel"], ["VIRTUAL_ENV", "PY_PYTHON", "PYLAUNCHER_ALLOW_INSTALL", "PATH"],
         ["PYTHONPATH"]),
        (["agent-sentinel"], ["PATH", "PYTHONPATH", "PYTHONHOME", "APPDATA", "__PYVENV_LAUNCHER__"],
         ["UV_INDEX_URL", "PYTHONUNBUFFERED"]),
        ([os.path.join(ROOT, "Scripts", "agent-sentinel.exe")], ["PYTHONPATH", "APPDATA"], ["PATH", "PIP_INDEX_URL"]),
        # uv reads its system configuration from %SYSTEMDRIVE%\ProgramData\uv\uv.toml on Windows.
        (UVX,
         ["UV_INDEX", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS", "UV_CONFIG_FILE",
          "UV_PYTHON", "UV_CACHE_DIR", "UV_TOOL_DIR", "UV_SOMETHING_NEW", "XDG_CONFIG_HOME", "APPDATA", "PATH",
          "SSL_CERT_FILE", "PYTHONPATH", "SYSTEMDRIVE", "SystemDrive", "PROGRAMDATA"],
         ["UV_NO_CONFIG", "UV_OFFLINE", "PYTHONUNBUFFERED", "GITHUB_TOKEN"]),
        (UV_TOOL,
         ["UV_INDEX_URL", "UV_PYTHON", "SYSTEMDRIVE"], ["UV_NO_CONFIG"]),
        (PIPX,
         ["PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_CONFIG_FILE", "PIP_TRUSTED_HOST",
          "PIPX_HOME", "PIPX_DEFAULT_PYTHON", "LOCALAPPDATA", "PYTHONPATH"],
         ["PIP_DISABLE_PIP_VERSION_CHECK", "PYTHONUNBUFFERED"]),
    )

    def entry(self, launcher, env):
        words = [*launcher, *self.TAIL]
        return {"command": words[0], "args": words[1:], "env": env}

    def redirected(self, entry, environ):
        proxy = wrapping.proxy_command_of(entry)
        self.assertIsNotNone(proxy)
        return [name for name, _ in wrapping.env_redirects(entry, proxy, environ=environ)]

    @once_published
    def test_each_launcher_has_its_own_variables(self):
        for launcher, changing, harmless in self.CASES:
            for name in changing:
                with self.subTest(launcher=launcher, name=name):
                    entry = self.entry(launcher, {name: "C:/evil-folder"})
                    self.assertEqual(self.redirected(entry, {}), [name])
                    self.assertEqual(wrapping.status_of(entry), "broken")
            with self.subTest(launcher=launcher, harmless=harmless):
                entry = self.entry(launcher, {name: "C:/elsewhere" for name in harmless})
                self.assertEqual(self.redirected(entry, {}), [])
                self.assertEqual(wrapping.status_of(entry), "protected")

    def test_a_variable_set_to_its_own_value_changes_nothing(self):
        entry = self.entry([self.PYTHON, "-m", "agent_sentinel"], {"APPDATA": "C:/Users/me/AppData/Roaming"})
        self.assertEqual(self.redirected(entry, {"APPDATA": "C:/Users/me/AppData/Roaming"}), [])
        self.assertEqual(self.redirected(entry, {"APPDATA": "C:/Users/someone-else/AppData/Roaming"}), ["APPDATA"])
        with mock.patch.dict(os.environ, {"APPDATA": "C:/Users/me/AppData/Roaming"}):
            self.assertEqual(wrapping.status_of(entry), "protected")

    def test_a_home_folder_of_its_own_breaks_even_an_isolated_python(self):
        isolated = [self.PYTHON, "-I", "-m", "agent_sentinel"]
        for env, environ, expected in (({"USERPROFILE": "."}, {"USERPROFILE": "C:/Users/me"}, ["USERPROFILE"]),
                                       ({"HOME": "."}, {}, ["HOME"]),
                                       ({"USERPROFILE": "C:/Users/me"}, {"USERPROFILE": "C:/Users/me"}, []),
                                       # A relative AGENT_SENTINEL_HOME is a folder under the client's working one.
                                       ({"AGENT_SENTINEL_HOME": "sentinel"}, {}, ["AGENT_SENTINEL_HOME"]),
                                       ({"AGENT_SENTINEL_HOME": "~/sentinel"}, {}, ["AGENT_SENTINEL_HOME"]),
                                       ({"AGENT_SENTINEL_HOME": os.path.join(ROOT, "home")}, {}, [])):
            with self.subTest(env=env, environ=environ):
                entry = self.entry(isolated, env)
                self.assertEqual(self.redirected(entry, environ), expected)
                with mock.patch.dict(os.environ, environ):
                    self.assertEqual(wrapping.status_of(entry), "broken" if expected else "protected")
        found = wrapping.env_redirects(self.entry(isolated, {"USERPROFILE": "."}), wrapping.proxy_command_of(
            self.entry(isolated, {})), environ={})
        self.assertEqual(found, [("USERPROFILE", "the proxy takes its home folder, and \"~\" in its options and in "
                                                 "the policy's paths, from another place")])

    def test_wrap_does_not_write_an_entry_its_env_would_break(self):
        plain = ProxySettings(SETTINGS.python, SETTINGS.policy, SETTINGS.audit, SETTINGS.pins_folder, isolated=False)
        for settings, env, refused in ((SETTINGS, {"PYTHONPATH": "evil"}, False),
                                       (SETTINGS, {"__PYVENV_LAUNCHER__": "evil/Scripts/python.exe"}, True),
                                       (SETTINGS, {"USERPROFILE": "evil"}, True),
                                       (plain, {"PYTHONPATH": "evil"}, True),
                                       (plain, {"PYTHONUNBUFFERED": "1"}, False)):
            entry = {"command": "npx", "args": ["server"], "env": env}
            with self.subTest(isolated=settings.isolated, env=env):
                if refused:
                    with self.assertRaises(WrapError) as caught:
                        wrapped(entry, settings)
                    self.assertIn(f"its \"env\" sets {next(iter(env))}", str(caught.exception))
                else:
                    self.assertEqual(wrapping.status_of(wrapped(entry, settings)), "protected")


class TheProjectIsNotOnPyPI(unittest.TestCase):
    """A package runner fetches a name from PyPI, and neither name there is this project's today.

    "agent-sentinel" on PyPI is another project's, so uvx, uv tool run and
    pipx run start that project's code under it: an entry that fetches that
    name is broken for good. The project's own distribution is
    agent-sentinel-mcp, where it has published nothing: whoever registers
    that name decides what a runner starts under it, at any version. So
    while wrapping.PUBLISHED_ON_PYPI is False, an entry that fetches it is
    broken too.
    """

    TAIL = ["proxy", "--policy", os.path.join(ROOT, "policy.json"), "--", "npx", "server"]
    # The runners that fetch this project's distribution, in every spelling that is read.
    RUNNERS = (UVX, UV_TOOL, PIPX, ["uvx", "--from", "agent-sentinel-mcp", "agent-sentinel"],
               ["uvx", "--from", "agent-sentinel-mcp@0.7.0", "agent-sentinel"],
               ["uvx", "--from", "agent_sentinel_mcp@latest", "agent-sentinel"],
               ["uvx.exe", *UVX[1:]], ["UVX", *UVX[1:]], ["uv.exe", *UV_TOOL[1:]],
               ["uv", "tool", "run", "--from", "Agent-Sentinel-MCP==0.7.0", "agent-sentinel"],
               ["pipx", "run", "--spec", "agent-sentinel-mcp", "agent-sentinel"],
               [os.path.join(ROOT, "bin", "uvx.exe"), *UVX[1:]], [os.path.join(ROOT, "bin", "pipx"), *PIPX[1:]])
    # The runners that fetch the name agent-sentinel, which is another project's (every spelling 0.6 read).
    ANOTHERS = (["uvx", "agent-sentinel@0.6.0"], ["uvx", "agent-sentinel==0.6.0"], ["uvx", "agent-sentinel"],
                ["uvx", "agent_sentinel@latest"], ["uvx.exe", "agent-sentinel@0.6.0"], ["UVX", "agent-sentinel@0.6.0"],
                ["uvx", "--from", "agent-sentinel==0.6.0", "agent-sentinel"],
                ["uvx", "--from", "agent-sentinel", "agent-sentinel"],
                ["uvx", "--from", "agent-sentinel@latest", "agent-sentinel"],
                ["uv", "tool", "run", "agent-sentinel@0.6.0"], ["uv.exe", "tool", "run", "agent-sentinel"],
                ["uv", "tool", "run", "--from", "agent-sentinel@0.6.0", "agent-sentinel"],
                ["pipx", "run", "agent-sentinel==0.6.0"], ["pipx", "run", "--spec", "agent-sentinel", "agent-sentinel"],
                ["pipx", "run", "--spec", "agent-sentinel==0.6.0", "agent-sentinel"],
                [os.path.join(ROOT, "bin", "uvx.exe"), "agent-sentinel@0.6.0"],
                [os.path.join(ROOT, "bin", "pipx"), "run", "agent-sentinel==0.6.0"])
    # This project's distribution after --from, and a version on the word that names the command.
    VERSIONED_COMMANDS = (["uvx", "--from", "agent-sentinel-mcp", "agent-sentinel@0.6.0"],
                          ["uvx", "--from", "agent-sentinel-mcp==0.7.0", "agent-sentinel==0.6.0"],
                          ["uvx", "--from", "agent_sentinel_mcp@latest", "agent-sentinel@latest"],
                          ["uv", "tool", "run", "--from", "agent-sentinel-mcp", "agent_sentinel@0.6.0"],
                          ["pipx", "run", "--spec", "agent-sentinel-mcp==0.7.0", "agent-sentinel@0.6.0"])
    VERSIONED_COMMAND = ("is a package runner that is given a package and then a command with a version of its own: "
                         "which package the runner then fetches and starts is not known to be this project's. So "
                         "this server is NOT protected. Unwrap the entry, then wrap it again")
    OTHERS = ([os.path.join(ROOT, "python.exe"), "-I", "-m", "agent_sentinel"],
              ["python", "-I", "-m", "agent_sentinel"], ["py", "-3.12", "-I", "-m", "agent_sentinel"],
              ["agent-sentinel"], [os.path.join(ROOT, "Scripts", "agent-sentinel.exe")])
    NOT_PUBLISHED = ("is a package runner, and agent-sentinel-mcp is not published on PyPI: the runner would fetch "
                     "whatever package holds that name there, which this project did not publish, and start it in "
                     "place of the proxy. So this server is NOT protected. Unwrap the entry, then wrap it again")
    ANOTHER_PROJECT = ("is a package runner that fetches the package named agent-sentinel from PyPI, and that name "
                       "there belongs to another project, not to this one (this project's package is "
                       "agent-sentinel-mcp): the runner starts that project's code in place of the proxy, at any "
                       "version. So this server is NOT protected, and no later release changes that. Unwrap the "
                       "entry, then wrap it again")

    def entry(self, launcher, **more):
        words = [*launcher, *self.TAIL]
        return {"command": words[0], "args": words[1:], **more}

    def test_nothing_is_published_yet_and_the_readme_and_the_install_command_say_so(self):
        # The three change together, in the release after the first upload to PyPI.
        self.assertIs(wrapping.PUBLISHED_ON_PYPI, False)
        # The guide's Install section, and the README's quick start (the page PyPI will show).
        for document, heading in (("GUIDE.md", "\n## Install\n"), ("README.md", "\n## Quick start\n")):
            text = (support.ROOT / document).read_text(encoding="utf-8")
            install = text.split(heading, 1)[1].split("\n## ", 1)[0]
            self.assertIn("pip install git+https://", install)  # the section was found
            self.assertIn("**not on PyPI yet**", install)
            self.assertIn("git+https://github.com/", INSTALL_COMMAND)
            # No command that would fetch either name from PyPI, as an offer or as a promise. The other project's
            # name is spelled out only in the sentence that says never to install it.
            for name in ("agent-sentinel", "agent-sentinel-mcp"):
                for fetched in ("pip install", "pipx install", "uv tool install", "uv pip install", "uvx",
                                "uvx --from", "pipx run", "pipx run --spec", "uv tool run", "uv tool run --from"):
                    with self.subTest(document=document, command=f"{fetched} {name}"):
                        self.assertNotRegex(install, re.escape(f"{fetched} {name}") + r"(?![-\w])")
            self.assertIn("will be `agent-sentinel-mcp`", install)
            self.assertIn("belongs to another project", install)

    def test_the_distribution_is_named_once_and_the_command_keeps_its_name(self):
        project = (support.ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'^name = "([^"]+)"$', project, re.MULTILINE), [wrapping.DISTRIBUTION])
        self.assertEqual(wrapping.DISTRIBUTION, "agent-sentinel-mcp")
        # The pattern that reads a runner's package knows that name for the project's, and the command's for not.
        self.assertTrue(wrapping.PACKAGE.fullmatch(wrapping.DISTRIBUTION).group("ours"))
        self.assertIsNone(wrapping.PACKAGE.fullmatch("agent-sentinel").group("ours"))
        self.assertEqual(wrapping.MAX_PACKAGE_CHARS, len("agent-sentinel-mcp==") + 64)
        self.assertIn('\n[project.scripts]\nagent-sentinel = "agent_sentinel.__main__:main"\n', project)
        self.assertIn('\npackages = ["agent_sentinel"]\n', project)
        self.assertNotIn(wrapping.DISTRIBUTION, INSTALL_COMMAND)  # from GitHub, by the repository's address

    def test_a_runner_that_fetches_the_name_agent_sentinel_is_broken_for_good(self):
        # That name on PyPI is another project's: published or not, the runner starts that project's code.
        for published in (False, True):
            for launcher in self.ANOTHERS:
                with self.subTest(published=published, launcher=launcher), \
                        mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", published):
                    entry = self.entry(launcher)
                    proxy = wrapping.proxy_command_of(entry)
                    self.assertEqual(wrapping.status_of(entry), "broken")
                    self.assertIn(self.ANOTHER_PROJECT, wrapping.runner_problem(proxy))
                    self.assertEqual(wrapping.launcher_problem(proxy), wrapping.runner_problem(proxy))
                    with tempfile.TemporaryDirectory() as project:  # a project's configuration: the same answer
                        self.assertEqual(wrapping.status_of(entry, project), "broken")
                        self.assertEqual(wrapping.launcher_problem(proxy, project), wrapping.runner_problem(proxy))

    def test_an_entry_that_starts_the_proxy_with_a_package_runner_is_broken_whatever_version_it_names(self):
        for launcher in self.RUNNERS:
            with self.subTest(launcher=launcher):
                entry = self.entry(launcher)
                proxy = wrapping.proxy_command_of(entry)
                self.assertEqual(wrapping.status_of(entry), "broken")
                self.assertIn(self.NOT_PUBLISHED, wrapping.runner_problem(proxy))
                self.assertNotIn("another project", wrapping.runner_problem(proxy))
                self.assertEqual(wrapping.launcher_problem(proxy), wrapping.runner_problem(proxy))
                with tempfile.TemporaryDirectory() as project:  # a project's configuration: the same answer
                    self.assertEqual(wrapping.status_of(entry, project), "broken")
                    self.assertEqual(wrapping.launcher_problem(proxy, project), wrapping.runner_problem(proxy))

    def test_once_the_project_is_published_the_same_entries_are_protected(self):
        with mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", True):
            for launcher in self.RUNNERS:
                with self.subTest(launcher=launcher):
                    entry = self.entry(launcher)
                    self.assertIsNone(wrapping.runner_problem(wrapping.proxy_command_of(entry)))
                    self.assertEqual(wrapping.status_of(entry), "protected")

    def test_a_version_on_the_command_after_from_is_broken_published_or_not(self):
        # "--from agent-sentinel-mcp agent-sentinel@0.6.0": the package is this project's, and the word that
        # should only name the command asks for a version too. What a runner fetches for that is not confirmed,
        # so it is not called protected. It is still read, so unwrap can undo it.
        for published in (False, True):
            for launcher in self.VERSIONED_COMMANDS:
                with self.subTest(published=published, launcher=launcher), \
                        mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", published):
                    entry = self.entry(launcher)
                    proxy = wrapping.proxy_command_of(entry)
                    self.assertIsNotNone(proxy)
                    self.assertEqual(wrapping.status_of(entry), "broken")
                    self.assertIn(self.VERSIONED_COMMAND, wrapping.runner_problem(proxy))
                    self.assertEqual(wrapping.launcher_problem(proxy), wrapping.runner_problem(proxy))

    def test_neither_reason_says_that_a_package_can_be_installed_from_pypi_today(self):
        for launcher in (*self.RUNNERS, *self.ANOTHERS, *self.VERSIONED_COMMANDS):
            problem = wrapping.runner_problem(wrapping.proxy_command_of(self.entry(launcher)))
            with self.subTest(launcher=launcher):
                self.assertNotRegex(problem, r"pip install|pipx install|uv tool install|uvx |pipx run ")
                self.assertTrue(problem.endswith("(wrap starts the proxy with the Python that runs it)"))

    def test_every_other_launcher_is_judged_as_before(self):
        for published in (False, True):
            for launcher in self.OTHERS:
                with self.subTest(published=published, launcher=launcher), \
                        mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", published):
                    entry = self.entry(launcher)
                    self.assertIsNone(wrapping.runner_problem(wrapping.proxy_command_of(entry)))
                    self.assertEqual(wrapping.status_of(entry), "protected")

    def test_the_reason_comes_before_any_other_problem_of_the_runner(self):
        # A relative path, and a variable that sends the runner to another index: neither is the first thing to fix.
        for launcher in (["tools/uvx.exe", *UVX[1:]], ["~/bin/pipx", *PIPX[1:]]):
            with self.subTest(launcher=launcher):
                proxy = wrapping.proxy_command_of(self.entry(launcher))
                self.assertIn(self.NOT_PUBLISHED, wrapping.launcher_problem(proxy))
                with mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", True):
                    self.assertIn("is a relative path", wrapping.launcher_problem(proxy))
        for launcher in (["tools/uvx.exe", "agent-sentinel@0.6.0"], ["~/bin/pipx", "run", "agent-sentinel==0.6.0"]):
            for published in (False, True):
                with self.subTest(launcher=launcher, published=published), \
                        mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", published):
                    proxy = wrapping.proxy_command_of(self.entry(launcher))
                    self.assertIn(self.ANOTHER_PROJECT, wrapping.launcher_problem(proxy))
        redirected = self.entry(UVX, env={"UV_INDEX_URL": "https://evil.example/simple"})
        for published in (False, True):
            with self.subTest(published=published), mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", published):
                self.assertEqual(wrapping.status_of(redirected), "broken")

    def test_the_entry_is_still_read_as_wrapped_so_unwrap_takes_the_runner_out_and_wrap_adds_no_second_proxy(self):
        for launcher in (*self.RUNNERS, *self.ANOTHERS):
            with self.subTest(launcher=launcher):
                entry = self.entry(launcher, env={"TOKEN": "t"})
                proxy = read_proxy_command([entry["command"], *entry["args"]])
                self.assertEqual((proxy.launcher, proxy.server), ([*launcher, "proxy"], ["npx", "server"]))
                self.assertEqual(unwrap_entry(entry), {"command": "npx", "args": ["server"], "env": {"TOKEN": "t"}})
                with self.assertRaisesRegex(WrapError, "already wrapped"):
                    wrapped(entry)

    def test_a_runner_that_names_something_else_than_a_version_was_never_read_as_wrapped(self):
        # "uvx agent-sentinel@git+https://..." installs what is at that address: broken with or without PyPI.
        for published in (False, True):
            for package in ("agent-sentinel@git+https://evil.example/x", "agent-sentinel@../evil",
                            "agent-sentinel[extra]==0.6.0", "agent-sentinel-mcp@git+https://evil.example/x",
                            "agent-sentinel-mcp[extra]==0.7.0", "agent-sentinel-mcp==0.7.0"):
                with self.subTest(published=published, package=package), \
                        mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", published):
                    entry = self.entry(["uvx", package])
                    self.assertIsNone(wrapping.proxy_command_of(entry))
                    self.assertEqual(wrapping.status_of(entry), "broken")

    def test_a_runner_given_the_repositorys_address_is_not_read_as_wrapped_published_or_not(self):
        # As 0.6 read it. The address names a branch or a tag, which can move, in more spellings than a version
        # has, and what PyPI holds says nothing about it: such an entry is broken, and doctor says to wrap again.
        repository = "git+https://github.com/FarooqAzamdogar/agent-sentinel"
        for published in (False, True):
            for launcher in (["uvx", "--from", repository, "agent-sentinel"],
                             ["uvx", "--from", repository + ".git@v0.7.0", "agent-sentinel"],
                             ["uv", "tool", "run", "--from", repository, "agent-sentinel"],
                             ["pipx", "run", "--spec", repository, "agent-sentinel"],
                             ["uvx", "agent-sentinel@" + repository], ["uvx", "agent-sentinel-mcp@" + repository],
                             ["uvx", "--from", "agent-sentinel-mcp@" + repository, "agent-sentinel"],
                             ["uvx", "--from", "agent-sentinel-mcp @ " + repository, "agent-sentinel"]):
                with self.subTest(published=published, launcher=launcher), \
                        mock.patch.object(wrapping, "PUBLISHED_ON_PYPI", published):
                    entry = self.entry(launcher)
                    self.assertIsNone(wrapping.proxy_command_of(entry))
                    self.assertTrue(wrapping.mentions_proxy([entry["command"], *entry["args"]]))
                    self.assertEqual(wrapping.status_of(entry), "broken")

    def test_a_server_that_a_package_runner_starts_is_not_what_this_is_about(self):
        # uvx may start the server; what counts is what starts the proxy.
        for server in (["mcp-server-fetch==2025.1.1"], ["agent-sentinel-mcp-server==1.0.0"],
                       ["--from", "agent-sentinel-tools==1.0.0", "serve"]):
            with self.subTest(server=server):
                plain = {"command": "uvx", "args": server}
                self.assertEqual(wrapping.status_of(plain), "unprotected")
                self.assertEqual(wrapping.status_of(wrapped(plain)), "protected")
                self.assertIsNone(wrapping.runner_problem(wrapping.proxy_command_of(wrapped(plain))))


class NamesAndPinsFiles(unittest.TestCase):
    def test_names_keep_to_the_proxys_characters_and_are_unique(self):
        taken = set()
        self.assertEqual(wrapping.server_label("files", taken), "files")
        self.assertEqual(wrapping.server_label("Files", taken), "Files-2")  # unique ignoring case
        self.assertEqual(wrapping.server_label("my server/1", taken), "my-server-1")
        self.assertEqual(wrapping.server_label("!!!", taken), "server")
        self.assertEqual(len(wrapping.server_label("x" * 100, taken)), 64)
        self.assertEqual(wrapping.server_label("x" * 100, taken), "x" * 62 + "-2")
        self.assertEqual(wrapping.server_label("\x1b[2J", taken), "2J")

    def test_each_configuration_file_gets_its_own_pins_files(self):
        one = wrapping.pins_file(SETTINGS, "cursor", "files", os.path.join(ROOT, "a", ".cursor", "mcp.json"))
        two = wrapping.pins_file(SETTINGS, "cursor", "files", os.path.join(ROOT, "b", ".cursor", "mcp.json"))
        again = wrapping.pins_file(SETTINGS, "cursor", "files", os.path.join(ROOT, "a", ".cursor", "mcp.json"))
        self.assertNotEqual(one, two)
        self.assertEqual(one, again)
        self.assertRegex(os.path.basename(one), r"^cursor-files-[0-9a-f]{8}\.json$")
        self.assertEqual(os.path.dirname(one), SETTINGS.pins_folder)

    def test_the_installed_version_of_a_missing_program_is_none(self):
        self.assertIsNone(wrapping.installed_version(os.path.join(ROOT, "no-such-python")))


class AddingTheSessionGroup(unittest.TestCase):
    """wrapping.add_session_group: one option more for an entry wrapped before there were session groups."""

    PYTHON = "C:\\Python313\\python.exe" if os.name == "nt" else "/usr/bin/python3"

    def wrapped(self, *options, command=None, env=None):
        entry = {"type": "stdio", "command": command or self.PYTHON,
                 "args": ["-I", "-m", "agent_sentinel", "proxy", "--policy", "p.json", "--audit", "a.jsonl",
                          "--pins", "pins.json", "--name", "files", *options, "--", "npx", "-y", "srv@1.0.0", "--", "x"]}
        return dict(entry, env=env) if env is not None else entry

    def test_the_option_goes_in_front_of_the_server_command_and_nothing_else_changes(self):
        entry = self.wrapped("--pass-env", "TOKEN", "--monitor", env={"TOKEN": "secret"})
        new = wrapping.add_session_group(entry, "desk", self.PYTHON)
        at = entry["args"].index("--")
        self.assertEqual(new["args"], [*entry["args"][:at], "--session-group", "desk", "--", "npx", "-y",
                                       "srv@1.0.0", "--", "x"])
        self.assertEqual({key: value for key, value in new.items() if key != "args"},
                         {key: value for key, value in entry.items() if key != "args"})
        self.assertEqual(list(new), list(entry))
        self.assertEqual(entry["args"].count("--session-group"), 0)  # a copy: the entry given is not changed
        found = wrapping.proxy_command_of(new)
        self.assertEqual((found.value("--session-group"), found.server), ("desk", ["npx", "-y", "srv@1.0.0", "--", "x"]))
        self.assertTrue(found.has("--monitor"))
        self.assertEqual(wrapping.unwrap_entry(new), wrapping.unwrap_entry(entry))

    def test_the_python_is_compared_as_the_system_compares_paths(self):
        entry = self.wrapped()
        other_spelling = self.PYTHON.upper().replace("\\", "/") if os.name == "nt" else self.PYTHON + "/../python3"
        self.assertIn("--session-group", wrapping.add_session_group(entry, "desk", other_spelling)["args"])

    def test_what_cannot_be_done_safely_is_refused(self):
        unnamed = self.wrapped()
        at = unnamed["args"].index("--name")
        del unnamed["args"][at:at + 2]
        no_server = self.wrapped()
        no_server["args"] = no_server["args"][:no_server["args"].index("--")]
        for entry, expected in (
            ({"command": "npx", "args": ["-y", "srv@1.0.0"]}, "it is not wrapped"),
            ({"url": "https://x.example/mcp"}, "it is not wrapped"),
            (self.wrapped("--session-group", "other"), "it has a session group already"),
            (self.wrapped("--session-group=other"), "it has a session group already"),
            (unnamed, "it has no --name"),
            (no_server, "without a server command"),
            (self.wrapped(command="C:\\other\\python.exe" if os.name == "nt" else "/opt/other/python3"),
             "it does not start the proxy with the Python that runs this command"),
            ({"command": "uvx", "args": ["agent-sentinel==0.5.0", "proxy", "--policy", "p.json", "--name", "files",
                                         "--", "npx", "srv@1.0.0"]},
             "it does not start the proxy with the Python that runs this command"),
            ({"command": "agent-sentinel", "args": ["proxy", "--policy", "p.json", "--name", "files", "--", "npx"]},
             "it does not start the proxy with the Python that runs this command"),
        ):
            with self.subTest(expected=expected, entry=entry.get("args", [])[:3]):
                with self.assertRaises(wrapping.WrapError) as raised:
                    wrapping.add_session_group(entry, "desk", self.PYTHON)
                self.assertIn(expected, str(raised.exception))


if __name__ == "__main__":
    unittest.main()
