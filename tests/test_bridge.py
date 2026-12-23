"""The stdio bridge of `wrap --bridge` (agent_sentinel/bridge.py): the pin, the command line, every client's
remote entry bridged or left alone (and why), the way back, and what doctor and clients read of it.

Nothing here starts npx or the bridge: the tests read and write entries only.
"""

import os
import re
import shlex
import subprocess
import sys
import time
import unittest

import support  # noqa: F401  (sets up the import path, and time_limit)
from pathlib import Path
from unittest import mock

from agent_sentinel import advisories, bridge, launch, mcp_proxy, wrapping
from agent_sentinel.advisories import NPM, Advisory
from agent_sentinel.wrapping import ProxySettings, WrapError, unwrap_entry, wrap_entry

ROOT = Path(__file__).resolve().parent.parent
FOLDER = "C:\\sentinel" if sys.platform == "win32" else "/sentinel"
SETTINGS = ProxySettings(python=os.path.join(FOLDER, "python.exe"), policy=os.path.join(FOLDER, "policy.json"),
                         audit=os.path.join(FOLDER, "audit.jsonl"), pins_folder=os.path.join(FOLDER, "pins"))
ADDRESS = "https://mcp.example.com/mcp"
TOKEN = "Bearer ghp_abcdefghijklmnopqrstuvwxyz0123456789"


def same(one, other):
    """Equal, keys in the same order too."""
    return list(one.items()) == list(other.items())


def round_trip(entry, client="cursor", **options):
    """The remote entry bridged, wrapped, unwrapped and unbridged again."""
    return bridge.unbridged(unwrap_entry(wrap_entry(bridge.bridged(entry, client, **options), SETTINGS, "web", "P")))


class ThePin(unittest.TestCase):
    """The package, its exact version and the command are declared once, and held against advisories.py."""

    def test_the_pinned_version_is_counted_by_no_advisory_and_is_not_below_any_fix(self):
        ref = launch.runner_package(bridge.command(ADDRESS, bridge.DEFAULT_TRANSPORT))
        self.assertEqual((ref.name, ref.version, ref.source), (bridge.PACKAGE, bridge.VERSION, "registry"))
        self.assertIsNone(launch.unpinned_spec(ref))
        self.assertEqual(launch.advisory_findings(ref), [])  # a later advisory that counts the pin fails here
        fixes = [entry.fixed for entry in advisories.VULNERABLE if entry.name == bridge.PACKAGE]
        self.assertTrue(fixes)
        for fixed in fixes:
            self.assertIs(launch.version_before(bridge.VERSION, fixed, NPM), False, fixed)
        self.assertFalse([entry for entry in advisories.MALICIOUS if entry.name == bridge.PACKAGE])

    def test_an_advisory_that_counts_the_pin_makes_a_bridged_entry_not_protected(self):
        later = Advisory(NPM, bridge.PACKAGE, None, "99.0.0", "GHSA-test", "a test advisory", "https://example.com")
        entry = wrap_entry(bridge.bridged({"url": ADDRESS}, "cursor"), SETTINGS, "web", "P")
        with mock.patch.object(advisories, "VULNERABLE", (*advisories.VULNERABLE, later)):
            package = launch.runner_package(bridge.command(ADDRESS, "http-first"))
            self.assertEqual(launch.advisory_findings(package)[0][0], "warn")
            state = bridge.state_of(entry, wrapping.proxy_command_of(entry).server)
            self.assertIn("has a known advisory", state.problem)
            self.assertEqual(wrapping.status_of(entry), "broken")
        self.assertEqual(wrapping.status_of(entry), "bridged")

    def test_the_package_and_version_are_written_in_one_module_only(self):
        sources = {path.name: path.read_text(encoding="utf-8") for path in (ROOT / "agent_sentinel").glob("*.py")}
        for name, text in sources.items():
            if name == "bridge.py":
                continue
            # The advisory list holds versions of other packages as data, and the hijacked release of the Zotero
            # server is numbered as this pin happens to be: that one entry is not the bridge's version.
            if name == "advisories.py":
                text = text.replace('"zotero-mcp-server", "0.18.1"', '"zotero-mcp-server", ""')
            with self.subTest(module=name):
                self.assertNotIn(bridge.VERSION, text)
                self.assertNotIn(bridge.SPEC, text)
                self.assertNotIn(bridge.MARKER + '"', text)
        self.assertEqual(bridge.SPEC, f"{bridge.PACKAGE}@{bridge.VERSION}")
        self.assertRegex(bridge.VERSION, r"[0-9]+\.[0-9]+\.[0-9]+")

    def test_the_readme_and_security_name_the_pinned_version_and_no_other(self):
        for name in ("GUIDE.md", "SECURITY.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(file=name):
                named = set(re.findall(r"mcp-remote[@ ]v?(\d+\.\d+\.\d+)", text)) | set(
                    re.findall(r"mcp-remote[^.\n]{0,80}?\((\d+\.\d+\.\d+)\)", text))
                self.assertIn(bridge.VERSION, named)
                # the versions an advisory names (0.1.10 is the README's sample of doctor's warning) are not the pin
                self.assertLessEqual(named - {bridge.VERSION}, {"0.1.10"})
                self.assertIn("seven days old", text)
                self.assertIn("https://github.com/punkpeye/mcp-remote", text)


class TheCommandLine(unittest.TestCase):
    def test_the_words_are_the_same_on_every_system_and_need_no_quoting(self):
        entry = bridge.bridged({"url": ADDRESS, "headers": {"Authorization": TOKEN, "X-Team": "blue"}}, "cursor")
        words = [entry["command"], *entry["args"]]
        self.assertEqual(words, [
            "npx", "-y", bridge.SPEC, ADDRESS, "--transport", "http-first",
            "--header", "Authorization:${AGENT_SENTINEL_BRIDGE_HEADER_AUTHORIZATION}",
            "--header", "X-Team:${AGENT_SENTINEL_BRIDGE_HEADER_X_TEAM}"])
        for platform in ("win32", "linux", "darwin"):
            with self.subTest(platform=platform):
                self.assertEqual(bridge.bridged({"url": ADDRESS, "headers": {"Authorization": TOKEN, "X-Team": "blue"}},
                                                "cursor", platform=platform), entry)
        # As the proxy hands them on: Windows quotes with list2cmdline, and npx is a batch file there, so cmd.exe
        # reads the line too; POSIX starts them without a shell. Not one word needs quoting, or holds what cmd.exe
        # reads, or the secret.
        self.assertEqual(subprocess.list2cmdline(words), " ".join(words))
        self.assertEqual(shlex.join(words[:-4]), " ".join(words[:-4]))  # ${...} needs quotes only for a shell
        self.assertFalse([word for word in words if mcp_proxy._CMD_SPECIAL & set(word)])
        self.assertNotIn("ghp_", " ".join(words))
        self.assertEqual(entry["env"]["AGENT_SENTINEL_BRIDGE_HEADER_AUTHORIZATION"], TOKEN)

    def test_doctor_and_the_launch_check_read_it_as_pinned_behind_the_proxy(self):
        entry = wrap_entry(bridge.bridged({"url": ADDRESS}, "claude-desktop"), SETTINGS, "web", "P")
        server = wrapping.proxy_command_of(entry).server
        self.assertEqual(server[:3], ["npx", "-y", bridge.SPEC])
        self.assertEqual([launch.unpinned_spec(ref) for ref in launch.runner_packages(server)], [None])
        self.assertEqual(launch.launch_risks(server), [])
        for npx in ("npx", "npx.cmd", "C:\\Program Files\\nodejs\\npx.cmd", "/usr/bin/npx"):  # as doctor may find it
            with self.subTest(npx=npx):
                refs = launch.runner_packages([npx, *server[1:]])
                self.assertEqual([launch.unpinned_spec(ref) for ref in refs], [None])
                self.assertEqual(bridge.read_command([npx, *server[1:]]).address, ADDRESS)

    def test_an_address_cmd_exe_would_change_is_bridged_only_off_windows(self):
        for address in ("https://x.example/m?a=1&b=2", "https://x.example/a%20b", "https://x.example/hi!"):
            with self.subTest(address=address):
                with self.assertRaisesRegex(WrapError, "cmd.exe would change"):
                    bridge.bridged({"url": address}, "cursor", platform="win32")
                entry = bridge.bridged({"url": address}, "cursor", platform="linux")
                self.assertEqual(entry["args"][2], address)  # as it is: the proxy starts it without a shell

    def test_the_transport_is_the_one_mcp_remote_documents_for_the_type(self):
        for kind, transport in (("http", "http-only"), ("HTTP", "http-only"), ("streamable-http", "http-only"),
                                ("streamableHttp", "http-only"), ("sse", "sse-only"), (None, "http-first")):
            entry = {"url": ADDRESS} if kind is None else {"type": kind, "url": ADDRESS}
            with self.subTest(kind=kind):
                bridged = bridge.bridged(entry, "vscode")
                self.assertEqual(bridged["args"][3:5], ["--transport", transport])
                self.assertEqual(bridged.get("type"), None if kind is None else "stdio")
                self.assertTrue(same(round_trip(entry, "vscode"), entry))
        for kind in ("ws", "websocket", "stdio", 3, "http-only"):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(WrapError, "documents Streamable HTTP and SSE only"):
                    bridge.bridged({"type": kind, "url": ADDRESS}, "vscode")

    def test_an_http_address_needs_the_option_and_gets_allow_http(self):
        with self.assertRaisesRegex(WrapError, "--bridge-allow-http"):
            bridge.bridged({"url": "http://10.0.0.5:8080/mcp"}, "cursor")
        entry = bridge.bridged({"url": "http://10.0.0.5:8080/mcp"}, "cursor", allow_http=True)
        self.assertEqual(entry["args"][3:], ["--transport", "http-first", "--allow-http"])
        self.assertNotIn("--allow-http", bridge.bridged({"url": ADDRESS}, "cursor", allow_http=True)["args"])
        self.assertTrue(same(round_trip({"url": "http://10.0.0.5:8080/mcp"}, allow_http=True),
                             {"url": "http://10.0.0.5:8080/mcp"}))


class EveryClientsRemoteEntry(unittest.TestCase):
    """Each client's documented remote entry: bridged and given back exactly, or left alone and why."""

    BRIDGED = (
        ("claude-desktop", {"url": ADDRESS}),
        ("claude-desktop", {"url": ADDRESS, "headers": {"Authorization": TOKEN}}),
        ("cursor", {"url": ADDRESS, "headers": {"Authorization": TOKEN, "X-Api-Version": "2"}}),
        ("cursor", {"headers": {"Authorization": TOKEN}, "url": ADDRESS}),  # in another order
        ("vscode", {"type": "http", "url": ADDRESS}),
        ("vscode", {"type": "sse", "url": "https://mcp.example.com/sse"}),
        ("claude-code", {"type": "http", "url": ADDRESS}),
        ("claude-code", {"url": ADDRESS, "type": "sse"}),
        ("windsurf", {"serverUrl": ADDRESS}),
        ("cursor", {"url": ADDRESS, "headers": {}}),
    )
    SKIPPED = (
        ("vscode", {"type": "http", "url": ADDRESS, "headers": {"Authorization": TOKEN}},
         "not known here whether this client fills in"),
        ("claude-code", {"type": "http", "url": ADDRESS, "headers": {"Authorization": TOKEN}},
         "Claude Code fills in"),
        ("windsurf", {"serverUrl": ADDRESS, "headers": {"Authorization": TOKEN}}, "not known here"),
        ("cursor", {"url": ADDRESS, "headers": {"Authorization": "Bearer ${env:TOKEN}"}}, "reference the client"),
        ("cursor", {"url": ADDRESS, "headers": {"Bad Name": "x"}}, "letters, digits"),
        ("cursor", {"url": ADDRESS, "headers": {"A": "x", "a": "y"}}, "letter case"),
        ("cursor", {"url": ADDRESS, "headers": {"A": "line\nbreak"}}, "control characters"),
        ("cursor", {"url": ADDRESS, "headers": {"A": 5}}, "not text"),
        ("cursor", {"url": ADDRESS, "headers": ["A: b"]}, "not an object"),
        ("cursor", {"url": ADDRESS, "headers": {f"H{n}": "x" for n in range(17)}}, "more than 16"),
        ("cursor", {"url": ADDRESS, "disabled": True}, "the key 'disabled'"),
        ("cursor", {"url": ADDRESS, "env": {"A": "b"}}, "the key 'env'"),
        ("cursor", {"url": ADDRESS, "command": "npx"}, "the key 'command'"),
        ("windsurf", {"serverUrl": ADDRESS, "url": ADDRESS}, "both"),
        ("vscode", {"type": "http"}, "no \"url\""),
        ("cursor", {"url": 5}, "not text"),
        ("cursor", {"url": "https://user:hunter2@mcp.example.com/mcp"}, "password or token"),
        ("cursor", {"url": "https://ghp_abcdefghijklmnopqrstuvwxyz0123456789@mcp.example.com/mcp"}, "token"),
        ("cursor", {"url": "https://mcp.example.com/mcp?apiKey=abc"}, "parameter 'apiKey'"),
        ("cursor", {"url": "https://mcp.example.com/ghp_abcdefghijklmnopqrstuvwxyz0123456789"}, "secret"),
        ("cursor", {"url": "https://mcp.example.com/${TENANT}/mcp"}, "fill in itself"),
        ("cursor", {"url": "https://mcp.example.com/a b"}, "a space"),
        ("cursor", {"url": "https://mcp.exämple.com/mcp"}, "not ASCII"),
        ("cursor", {"url": "wss://mcp.example.com/mcp"}, "not an https://"),
        ("cursor", {"url": "https:///nohost"}, "not an https://"),
        ("cursor", {"url": "https://mcp.example.com:port/"}, "cannot be read"),
        ("cursor", {"url": "https://x.example/" + "a" * 2100}, "longer than"),
        ("cursor", {"url": ""}, "empty"),
    )

    def test_each_one_read_with_certainty_is_bridged_and_given_back_exactly(self):
        for client, entry in self.BRIDGED:
            with self.subTest(client=client, entry=entry):
                bridged = bridge.bridged(entry, client)
                self.assertEqual(wrapping.kind_of(bridged), "stdio")
                self.assertTrue(same(bridge.unbridged(bridged), entry))
                self.assertTrue(same(round_trip(entry, client), entry))
                for value in entry.get("headers", {}).values():
                    self.assertNotIn(value, bridged["args"])  # the secret is in env, never in the arguments
                    self.assertIn(value, bridged["env"].values())

    def test_any_other_is_left_alone_with_the_reason(self):
        for client, entry, why in self.SKIPPED:
            with self.subTest(client=client, entry=entry):
                with self.assertRaises(WrapError) as raised:
                    bridge.bridged(entry, client)
                self.assertIn(why, str(raised.exception))
                self.assertNotIn("hunter2", str(raised.exception))
                self.assertNotIn("ghp_", str(raised.exception))

    def test_the_wrapped_entry_passes_each_variable_on_and_changes_nothing_that_starts(self):
        entry = wrap_entry(bridge.bridged({"url": ADDRESS, "headers": {"Authorization": TOKEN}}, "cursor"),
                           SETTINGS, "web", "P")
        args = entry["args"]
        self.assertEqual([args[at + 1] for at, word in enumerate(args) if word == "--pass-env"],
                         [bridge.MARKER, "AGENT_SENTINEL_BRIDGE_HEADER_AUTHORIZATION"])
        self.assertEqual(wrapping.env_redirects(entry, wrapping.proxy_command_of(entry), environ={}), [])


class TheWayBack(unittest.TestCase):
    def bridged(self, **changes):
        entry = bridge.bridged({"type": "http", "url": ADDRESS, "headers": {"Authorization": TOKEN}}, "cursor")
        entry.update(changes)
        return entry

    def test_a_new_version_of_the_bridge_still_gives_the_remote_entry_back(self):
        entry = self.bridged()
        entry["args"][1] = f"{bridge.PACKAGE}@0.18.0"
        self.assertEqual(bridge.unbridged(entry), {"type": "http", "url": ADDRESS, "headers": {"Authorization": TOKEN}})

    def test_an_entry_changed_in_any_other_way_is_not_given_back(self):
        changes = {
            "an option added": lambda e: e["args"].append("--debug"),
            "another transport": lambda e: e["args"].__setitem__(4, "sse-only"),
            "another program": lambda e: e.__setitem__("command", "node"),
            "a value taken out of env": lambda e: e["env"].pop("AGENT_SENTINEL_BRIDGE_HEADER_AUTHORIZATION"),
            "a variable added to env": lambda e: e["env"].__setitem__("DEBUG", "1"),
            "a damaged marker": lambda e: e["env"].__setitem__(bridge.MARKER, "url url"),
            "a marker of another key": lambda e: e["env"].__setitem__(bridge.MARKER, "type=http cwd headers"),
            "a key added": lambda e: e.__setitem__("cwd", "/tmp"),
            "the type changed": lambda e: e.__setitem__("type", "http"),
            "allow-http added": lambda e: e["args"].insert(5, "--allow-http"),
            "a header renamed": lambda e: e["args"].__setitem__(
                6, "Auth:${AGENT_SENTINEL_BRIDGE_HEADER_AUTHORIZATION}"),
        }
        for what, change in changes.items():
            with self.subTest(change=what):
                entry = self.bridged()
                change(entry)
                with self.assertRaises(WrapError):
                    bridge.unbridged(entry)

    def test_only_an_entry_with_the_marker_is_one_wrap_bridge_wrote(self):
        hand_written = {"command": "npx", "args": ["-y", bridge.SPEC, ADDRESS, "--transport", "http-first"]}
        self.assertFalse(bridge.marked(hand_written))
        self.assertTrue(bridge.marked(self.bridged()))
        for entry in (None, [], {"env": None}, {"env": ["AGENT_SENTINEL_BRIDGE"]}):
            self.assertFalse(bridge.marked(entry))
        with self.assertRaises(WrapError):
            bridge.unbridged(hand_written)


class WhatDoctorAndClientsRead(unittest.TestCase):
    def wrapped(self, spec=bridge.SPEC):
        entry = wrap_entry(bridge.bridged({"url": ADDRESS}, "cursor"), SETTINGS, "web", "P")
        server = wrapping.proxy_command_of(entry).server
        server[2] = spec
        return entry, server

    def test_a_pinned_bridge_without_an_advisory_is_protected(self):
        state = bridge.state_of(*self.wrapped())
        self.assertEqual((state.version, state.address, state.problem), (bridge.VERSION, ADDRESS, None))
        self.assertIn(f"through the bridge {bridge.PACKAGE} {bridge.VERSION}: {ADDRESS}", state.protected_text())

    def test_an_unpinned_or_vulnerable_or_changed_bridge_is_not_and_says_why(self):
        for spec, why in ((bridge.PACKAGE, "not pinned"), (f"{bridge.PACKAGE}@latest", "not pinned"),
                          (f"{bridge.PACKAGE}@^0.17.0", "not pinned"), (f"{bridge.PACKAGE}@0.1.15", "CVE-2025-6514"),
                          ("other-bridge@1.0.0", "does not run mcp-remote")):
            with self.subTest(spec=spec):
                state = bridge.state_of(*self.wrapped(spec))
                self.assertIn(why, state.problem)

    def test_an_address_is_shown_with_its_credential_masked(self):
        entry, server = self.wrapped()
        server[3] = "https://sam:hunter2@mcp.example.com/mcp"
        state = bridge.state_of(entry, server)
        self.assertNotIn("hunter2", state.address)
        self.assertIn("mcp.example.com", state.address)

    def test_an_entry_without_the_marker_is_not_a_bridged_one(self):
        entry = wrap_entry({"command": "npx", "args": ["-y", f"{bridge.PACKAGE}@0.1.15", ADDRESS]}, SETTINGS, "w", "P")
        self.assertIsNone(bridge.state_of(entry, wrapping.proxy_command_of(entry).server))
        self.assertEqual(wrapping.status_of(entry), "protected")  # as 0.8.0 judged it


class HostileEntries(unittest.TestCase):
    def test_long_and_many_are_bounded_and_fast(self):
        started = time.monotonic()
        entries = [{"url": "https://x.example/" + "a" * 1_000_000},
                   {"url": ADDRESS, "headers": {f"H{n}": "x" for n in range(100_000)}},
                   {"url": ADDRESS, "headers": {"A": "x" * 1_000_000}}]
        for entry in entries:
            with self.assertRaises(WrapError):
                bridge.bridged(entry, "cursor")
        marker = self.bridged_with_marker("url " * 100_000)
        with self.assertRaises(WrapError):
            bridge.unbridged(marker)
        with self.assertRaises(WrapError):
            bridge.read_command(["npx", "-y", bridge.SPEC, ADDRESS] + ["--header"] * 200_000)
        self.assertLess(time.monotonic() - started, support.time_limit(5))

    def bridged_with_marker(self, marker):
        entry = bridge.bridged({"url": ADDRESS}, "cursor")
        entry["env"][bridge.MARKER] = marker
        return entry

    def test_hostile_text_in_a_reason_is_printable(self):
        with self.assertRaises(WrapError) as raised:
            bridge.bridged({"url": ADDRESS, "\x1b]0;evil\x07": 1}, "cursor")
        self.assertNotIn("\x1b", str(raised.exception))
        self.assertFalse(re.search(r"[\x00-\x08\x0b-\x1f]", str(raised.exception)))


if __name__ == "__main__":
    unittest.main()
