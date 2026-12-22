"""Tests for the argument matchers (matchers.py) and how a policy loads them.

Path tests run with both Windows and POSIX path rules on every machine: the
matcher takes the path module and the current and home folders as
parameters, so no test depends on where it runs or touches a real folder,
except the few marked as using this machine's own rules.
"""

import ipaddress
import json
import ntpath
import os
import posixpath
import random
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import support
from support import ROOT  # noqa: F401  (puts the package on the path)
from agent_sentinel import Policy, PolicyError, matchers, templates
from agent_sentinel.matchers import PathMatcher, read_email_domain, read_url


def rule(entry, deny=False, **rule_options):
    """A policy whose tool "t" has this one argument entry."""
    side = "deny_args" if deny else "allow_args"
    return Policy.from_dict({"tools": {"t": {"action": "allow", side: [entry], **rule_options}}})


def verdict(policy, **args):
    return policy.evaluate("t", args).action


def rejected(test, data, *fragments):
    """Assert that loading `data` fails, with every fragment in the message."""
    with test.assertRaises(PolicyError) as caught:
        Policy.from_dict(data)
    for fragment in fragments:
        test.assertIn(fragment, str(caught.exception))
    return str(caught.exception)


def entry_rejected(test, entry, *fragments, deny=False):
    side = "deny_args" if deny else "allow_args"
    return rejected(test, {"tools": {"t": {"action": "allow", side: [entry]}}}, *fragments)


WINDOWS = {"flavour": ntpath, "current_folder": lambda: r"C:\work\app", "home_folder": lambda: r"C:\Users\me"}
POSIX = {"flavour": posixpath, "current_folder": lambda: "/work/app", "home_folder": lambda: "/home/me"}


class CountingPattern:
    """A compiled pattern that records the length of each text it runs on."""

    def __init__(self, pattern):
        self.pattern = pattern
        self.runs = []

    def sub(self, replacement, text):
        self.runs.append(len(text))
        return self.pattern.sub(replacement, text)


def counting_alias_patterns():
    """matchers._WINDOWS_ALIAS_PATTERNS with each pattern in a CountingPattern, and the list of those."""
    counters = []

    def counted(part):
        if not isinstance(part, re.Pattern):
            return part
        counters.append(CountingPattern(part))
        return counters[-1]

    return tuple(tuple(map(counted, entry)) for entry in matchers._WINDOWS_ALIAS_PATTERNS), counters


# ---- the simple matchers -----------------------------------------------------------

class Contains(unittest.TestCase):
    def test_plain_fields_do_not_need_percent_decoding_or_folder_lookups(self):
        from agent_sentinel import commands

        policy = rule({"arg": "*", "contains": ".aws/credentials"}, deny=True)
        with mock.patch("agent_sentinel.policy.decoded_spellings", wraps=matchers.decoded_spellings) as decode, \
                mock.patch.object(commands, "names_in_the_folder", wraps=commands.names_in_the_folder) as names:
            self.assertEqual(verdict(policy, values=[1, 2.5, "credentials"]), "allow")
            decode.assert_not_called()
            names.assert_not_called()
        self.assertEqual(verdict(policy, values=[1, "%252Eaws%2Fcredentials"]), "block")
        with commands.run_as("/home/me/.aws"):
            self.assertEqual(verdict(policy, values=[1, "credentials"]), "block")
        with commands.run_as("unreadable\0path"):
            self.assertEqual(verdict(policy, values=[1]), "block")
        self.assertEqual(verdict(policy, values=[1, "credentials"]), "allow")

    def test_contains_denies_the_text_anywhere_in_any_case(self):
        policy = rule({"arg": "*", "contains": "id_rsa"}, deny=True)
        self.assertEqual(verdict(policy, path="/home/me/.ssh/ID_RSA.pub"), "block")
        self.assertEqual(verdict(policy, path="a.txt", more={"nested": ["x/id_rsa"]}), "block")
        self.assertEqual(verdict(policy, path="a.txt"), "allow")

    def test_contains_is_literal_text_not_a_pattern(self):
        policy = rule({"arg": "q", "contains": "a.b"}, deny=True)
        self.assertEqual(verdict(policy, q="xa.by"), "block")
        self.assertEqual(verdict(policy, q="axb"), "allow")

    def test_contains_sees_through_percent_encoding(self):
        policy = rule({"arg": "uri", "contains": ".ssh"}, deny=True)
        self.assertEqual(verdict(policy, uri="file:///home/me/%2Essh/x"), "block")

    def test_contains_is_refused_in_allow_args_with_the_reason(self):
        entry_rejected(self, {"arg": "url", "contains": "example.com"}, "only used in deny_args", "whole value")

    def test_contains_needs_text_that_is_not_empty(self):
        for value in ("", 5, ["a"], None, True):
            with self.subTest(value=value):
                entry_rejected(self, {"arg": "q", "contains": value}, "'contains' must be text", deny=True)


class OneOf(unittest.TestCase):
    def test_one_of_accepts_only_the_listed_values_exactly(self):
        policy = rule({"arg": "env", "one_of": ["staging", "prod"]})
        self.assertEqual(verdict(policy, env="prod"), "allow")
        for value in ("Prod", "prod ", "production", "", "prod\n"):
            with self.subTest(value=value):
                self.assertEqual(verdict(policy, env=value), "block")

    def test_every_entry_of_a_list_must_be_listed(self):
        policy = rule({"arg": "env", "one_of": ["staging", "prod"]})
        self.assertEqual(verdict(policy, env=["staging", "prod"]), "allow")
        self.assertEqual(verdict(policy, env=["staging", "dev"]), "block")

    def test_numbers_and_flags_are_compared_as_json_writes_them(self):
        policy = rule({"arg": "n", "one_of": ["1", "2", "true"]})
        self.assertEqual(verdict(policy, n=2), "allow")
        self.assertEqual(verdict(policy, n=True), "allow")
        self.assertEqual(verdict(policy, n=2.5), "block")

    def test_one_of_in_deny_args_denies_an_exact_value_at_any_depth(self):
        policy = rule({"arg": "*", "one_of": ["--force"]}, deny=True)
        self.assertEqual(verdict(policy, flags=["-v", "--force"]), "block")
        self.assertEqual(verdict(policy, flags=["--forced"]), "allow")

    def test_one_of_needs_a_list_of_text(self):
        entry_rejected(self, {"arg": "n", "one_of": [1, 2]}, 'write 5 as "5"')
        for value in ([], "prod", None, {"a": 1}):
            with self.subTest(value=value):
                entry_rejected(self, {"arg": "env", "one_of": value}, "at least one entry")


class StartsWithAndEndsWith(unittest.TestCase):
    def test_starts_with_accepts_a_value_with_that_beginning_in_any_case(self):
        policy = rule({"arg": "path", "starts_with": "docs/"})
        self.assertEqual(verdict(policy, path="docs/a.txt"), "allow")
        self.assertEqual(verdict(policy, path="DOCS/a.txt"), "allow")
        self.assertEqual(verdict(policy, path="src/docs/a.txt"), "block")

    def test_starts_with_refuses_a_dot_dot_segment_in_any_spelling(self):
        policy = rule({"arg": "path", "starts_with": "docs/"})
        for value in ("docs/../../etc/passwd", "docs\\..\\secret", "docs/%2e%2e/secret", "docs/%252e%252e/x",
                      "docs/.."):
            with self.subTest(value=value):
                self.assertEqual(verdict(policy, path=value), "block")
        self.assertEqual(verdict(policy, path="docs/v1..v2.txt"), "allow")  # ".." inside a name is not a segment

    def test_ends_with_accepts_a_value_with_that_ending(self):
        policy = rule({"arg": "file", "ends_with": ".md"})
        self.assertEqual(verdict(policy, file="notes/README.MD"), "allow")
        self.assertEqual(verdict(policy, file="notes.md.exe"), "block")

    def test_case_lookalike_letters_do_not_pass(self):
        policy = rule({"arg": "host", "ends_with": ".acme-inc.com"})
        self.assertEqual(verdict(policy, host="mail.acme-inc.com"), "allow")
        self.assertEqual(verdict(policy, host="mail.acme-\u0131nc.com"), "block")

    def test_in_deny_args_they_deny_a_beginning_or_an_ending(self):
        starts = rule({"arg": "cmd", "starts_with": "rm "}, deny=True)
        ends = rule({"arg": "file", "ends_with": ".pem"}, deny=True)
        self.assertEqual(verdict(starts, cmd="RM -rf /"), "block")
        self.assertEqual(verdict(starts, cmd="echo rm x"), "allow")
        self.assertEqual(verdict(ends, file="keys/server.PEM"), "block")
        self.assertEqual(verdict(ends, file="server.pem.txt"), "allow")

    def test_they_need_text_that_is_not_empty(self):
        for key in ("starts_with", "ends_with"):
            for value in ("", 3, None, ["a"]):
                with self.subTest(key=key, value=value):
                    entry_rejected(self, {"arg": "x", key: value}, f"'{key}' must be text")


class NoOptions(unittest.TestCase):
    def test_a_value_that_starts_with_a_dash_is_refused(self):
        policy = rule({"arg": "target", "no_options": True})
        self.assertEqual(verdict(policy, target="main"), "allow")
        self.assertEqual(verdict(policy, target="feature-x"), "allow")  # a dash later is fine
        for value in ("--output=/home/me/.bashrc", "-x", "  --exec", -5):
            with self.subTest(value=value):
                self.assertEqual(verdict(policy, target=value), "block")

    def test_in_deny_args_it_sees_decoded_and_nested_values(self):
        policy = rule({"arg": "args", "no_options": True}, deny=True)
        self.assertEqual(verdict(policy, args=["file.txt", "--upload-pack=evil"]), "block")
        self.assertEqual(verdict(policy, args="%2D%2Doutput=x"), "block")
        self.assertEqual(verdict(policy, args=["file.txt"]), "allow")

    def test_two_entries_combine_it_with_another_matcher(self):
        policy = rule({"arg": "target", "pattern": r"[\w./=-]+"})
        both = Policy.from_dict({"tools": {"t": {"action": "allow", "allow_args": [
            {"arg": "target", "pattern": r"[\w./=-]+"}, {"arg": "target", "no_options": True},
        ]}}})
        self.assertEqual(verdict(policy, target="--output=x"), "allow")  # the pattern alone lets it through
        self.assertEqual(verdict(both, target="--output=x"), "block")
        self.assertEqual(verdict(both, target="main"), "allow")

    def test_no_options_must_be_true(self):
        for value in (False, "true", 1, None):
            with self.subTest(value=value):
                entry_rejected(self, {"arg": "x", "no_options": value}, "'no_options' must be true")


# ---- paths -------------------------------------------------------------------------

class PathsOnWindows(unittest.TestCase):
    def setUp(self):
        self.matcher = PathMatcher.for_roots([r"C:\work\app", "~/projects"], **WINDOWS)

    def test_paths_inside_a_root_are_accepted(self):
        for value in (r"C:\work\app\a.txt", "C:/work/app/sub/b.txt", "c:\\WORK\\App\\x", r"C:\work\app",
                      "docs/a.txt", r".\docs\a.txt", r"\work\app\x", "~/projects/site/index.html",
                      "file:///C:/work/app/x.txt", "file://localhost/C:/work/app/x.txt", r"C:\work\app\sub\..\y"):
            with self.subTest(value=value):
                self.assertTrue(self.matcher.accepts(value))

    def test_paths_outside_every_root_are_refused(self):
        for value in (r"C:\work\app2\x", r"C:\work", "C:/work/app/../app2/x", "../secret.txt", r"D:\work\app\x",
                      r"C:\Users\me\.ssh\id_rsa", "~/.ssh/id_rsa", "docs/%2e%2e/%2e%2e/x",
                      "docs/%252e%252e/%252e%252e/x"):
            with self.subTest(value=value):
                self.assertFalse(self.matcher.accepts(value))

    def test_windows_tricks_are_refused(self):
        for name, value in [
            ("short 8.3 name", r"C:\work\app\SSH~1\ID_ED2~1"),
            ("alternate data stream", r"C:\work\app\a.txt:hidden"),
            ("data stream type", r"C:\work\app\a.txt::$DATA"),
            ("long-path prefix", "\\\\?\\C:\\work\\app\\x"),
            ("device prefix", "\\\\.\\C:\\work\\app\\x"),
            ("NT object path", "\\??\\C:\\work\\app\\x"),
            ("network path", "\\\\server\\share\\x"),
            ("network path with slashes", "//server/share/x"),
            ("device name", r"C:\work\app\con"),
            ("device name with extension", r"C:\work\app\NUL.txt"),
            ("numbered device", r"C:\work\app\com1.log"),
            ("trailing space climbs", "C:\\work\\app\\.. \\x"),
            ("trailing dot", r"C:\work\app\secret."),
            ("three dots", r"C:\work\app\...\x"),
            ("drive-relative", "C:app\\x"),
            ("wildcard", r"C:\work\app\*.txt"),
            ("file URI on another computer", "file://server/share/x"),
            ("another user's home", "~admin/projects/x"),
            ("control character", "C:\\work\\app\\a\x00.txt"),
        ]:
            with self.subTest(trick=name):
                self.assertFalse(self.matcher.accepts(value))

    def test_a_case_lookalike_letter_is_not_the_letter_it_resembles(self):
        self.assertFalse(self.matcher.accepts("C:\\wor\u212a\\app\\x"))  # Kelvin sign, not K
        self.assertFalse(self.matcher.accepts("C:\\work\\app\u0130\\x"))

    def test_deny_matches_any_reading_ignoring_case(self):
        deny = PathMatcher.for_roots(["~/.ssh"], **WINDOWS)
        for value in ("~/.ssh/id_rsa", r"C:\USERS\ME\.SSH\id_rsa", "C:/Users/me/.ssh", "file:///C:/Users/me/.ssh/x",
                      r"C:\Users\me\x\..\.ssh\config"):
            with self.subTest(value=value):
                self.assertTrue(deny.found_in(value))
        self.assertFalse(deny.found_in(r"C:\work\app\notes.txt"))
        self.assertFalse(deny.found_in(r"C:\Users\me\.sshd\x"))

    def test_deny_denies_what_it_cannot_read(self):
        deny = PathMatcher.for_roots(["~/.ssh"], **WINDOWS)
        for value in (r"C:\Users\me\SSH~1\id_rsa", "\\\\localhost\\c$\\Users\\me\\.ssh", "~root/.ssh", "a" * 5000):
            with self.subTest(value=value[:40]):
                self.assertTrue(deny.found_in(value))

    def test_deny_sees_through_the_folders_windows_names_twice(self):
        # Every Windows has these junctions; reaching a root through them needs no link of the agent's.
        deny = PathMatcher.for_roots(["~/.ssh", r"C:\Users\me\AppData\Roaming\Claude",
                                      r"C:\Users\me\AppData\Local\Secrets", r"C:\ProgramData\Vault"], **WINDOWS)
        for value in (r"C:\Documents and Settings\me\.ssh\id_rsa",
                      r"C:\Users\me\Application Data\Claude\config.json",
                      r"C:\Documents and Settings\me\Application Data\Claude\config.json",
                      r"C:\Users\me\Local Settings\Secrets\x",
                      r"C:\Users\me\AppData\Local\Application Data\Secrets\x",
                      r"C:\Users\All Users\Vault\key",
                      r"C:\ProgramData\Application Data\Vault\key"):
            with self.subTest(value=value):
                self.assertTrue(deny.found_in(value))
        self.assertFalse(deny.found_in(r"C:\Documents and Settings\me\notes.txt"))
        self.assertFalse(deny.found_in(r"C:\Users\me\Application Data\Other\x"))

    def test_deny_sees_through_the_other_junctions_of_a_profile_programdata_and_documents(self):
        # `dir /AL` of C:\Users\Default (copied for every new user), C:\ProgramData and Documents lists these.
        roots = ["~/AppData", "~/Pictures", "~/Music", "C:/Users/Public", "C:/ProgramData/Microsoft"]
        deny = PathMatcher.for_roots(roots, **WINDOWS)
        history = PathMatcher.for_roots([r"C:\Users\me\AppData\Local\Microsoft\Windows\History",
                                         r"C:\Users\me\AppData\Local\Microsoft\Windows\INetCache"], **WINDOWS)
        for value in (r"C:\Users\me\Start Menu\Programs\Startup\evil.cmd", "~/Start Menu/Programs/Startup/evil.cmd",
                      r"C:\Users\me\SendTo\evil.lnk", r"C:\Users\me\Recent\report.lnk",
                      r"C:\Users\me\Templates\Normal.dotm", r"C:\Users\me\NetHood\x", r"C:\Users\me\PrintHood\x",
                      r"C:\Users\me\Cookies\x", r"C:\Documents and Settings\me\Start Menu\Programs\Startup\evil.cmd",
                      r"C:\ProgramData\Start Menu\Programs\StartUp\evil.cmd", r"C:\ProgramData\Templates\x",
                      r"C:\ProgramData\Desktop\evil.lnk", r"C:\ProgramData\Documents\x.txt",
                      r"C:\Users\All Users\Documents\x.txt", r"C:\Users\me\Documents\My Pictures\passport.jpg",
                      r"C:\Users\me\My Documents\My Music\song.mp3"):
            with self.subTest(value=value):
                self.assertTrue(deny.found_in(value))
        for value in (r"C:\Users\me\Local Settings\History\x", r"C:\Users\me\AppData\Local\Temporary Internet Files\x",
                      r"C:\Users\me\AppData\Local\Microsoft\Windows\Temporary Internet Files\x"):
            with self.subTest(value=value):
                self.assertTrue(history.found_in(value))
        # A folder of the same name elsewhere is no junction, and the real folders are not aliases of themselves.
        for value in (r"C:\work\app\templates\index.html", r"C:\work\Microsoft\Windows\Start Menu\Programs\x",
                      r"C:\Users\me\Documents\notes.txt", r"C:\Users\me\Desktop\x"):
            with self.subTest(value=value):
                self.assertFalse(deny.found_in(value))

    def test_deny_denies_a_value_with_more_alias_readings_than_it_follows(self):
        deny = PathMatcher.for_roots(["~/AppData"], **WINDOWS)
        names = ["templates", "recent", "sendto", "cookies", "nethood", "printhood", "start menu"]
        self.assertFalse(deny.found_in("C:\\work\\" + "\\".join(names[:4]) + "\\x"))
        self.assertTrue(deny.found_in("C:\\work\\" + "\\".join(names) + "\\x"))  # denied rather than read in part

    def test_deny_denies_a_value_whose_readings_are_too_long_to_follow(self):
        # Three alias names give 8 readings, well under the cap; at 4000 characters
        # each, they are more text than is searched for one value.
        deny = PathMatcher.for_roots(["~/AppData"], **WINDOWS)
        filler = "\\".join(["abcdefghij"] * 360)
        self.assertFalse(deny.found_in(r"C:\work\templates\recent\sendto\x"))
        self.assertTrue(deny.found_in("C:\\work\\templates\\recent\\sendto\\" + filler))
        self.assertFalse(deny.found_in("C:\\work\\templates\\" + filler))  # a long value with one alias is read

    def test_the_work_of_reading_aliases_is_bounded(self):
        # Counted, not timed: how often the alias patterns run, and on how much text.
        deny = PathMatcher.for_roots(["~/AppData"], **WINDOWS)

        def counted_check(value, denied):
            """The CountingPatterns after deny.found_in(value), which must answer `denied`."""
            patterns, counters = counting_alias_patterns()
            with mock.patch.object(matchers, "_WINDOWS_ALIAS_PATTERNS", patterns):
                self.assertEqual(deny.found_in(value), denied)
            return counters

        # A pattern runs only where its alias's text is.
        counters = counted_check(r"C:\Users\me\projects\app\src\main.py", denied=False)
        self.assertEqual(sum(len(counter.runs) for counter in counters), 0)
        # Five aliases give 32 readings, the most that are followed; each runs
        # only the five patterns whose alias it holds, not all of them. A sixth
        # alias gives 64, and the value is denied.
        names = "C:\\work\\templates\\recent\\sendto\\cookies\\nethood\\"
        counters = counted_check(names + "x", denied=False)
        self.assertLessEqual(sum(len(counter.runs) for counter in counters), 5 * matchers._MAX_ALIAS_READINGS)
        counted_check(names + "start menu\\x", denied=True)
        # At 4000 characters the readings soon grow too long and the value is
        # denied; until then each pattern runs at most once on each reading.
        counters = counted_check(names + "\\".join(["abcdefghij"] * 360), denied=True)
        most = max(sum(counter.runs) for counter in counters)
        self.assertLessEqual(most, matchers._MAX_ALIAS_CHARS + matchers._MAX_ALIAS_READINGS)

    def test_one_value_has_one_alias_budget_for_all_of_its_spellings_and_readings(self):
        # Counted, not timed, through a policy. "~/" is read twice (the home
        # folder and a folder named "~") and "%252541" has four spellings:
        # eight paths, each with the 32 readings of five aliases. A budget for
        # each path would follow all 256; one budget for the value denies it.
        original = PathMatcher.for_roots
        with mock.patch.object(PathMatcher, "for_roots", lambda roots, where: original(roots, where, **WINDOWS)):
            policy = rule({"arg": "path", "type": "path", "roots": ["~/.ssh"]}, deny=True)

        def evaluated(value):
            """The verdict of one evaluate of `value`, and how often the alias patterns ran in it."""
            patterns, counters = counting_alias_patterns()
            with mock.patch.object(matchers, "_WINDOWS_ALIAS_PATTERNS", patterns):
                action = verdict(policy, path=value)
            return action, sum(len(counter.runs) for counter in counters)

        action, runs = evaluated("~/w/recent/sendto/cookies/nethood/printhood/%252541")
        self.assertLessEqual(runs, 5 * matchers._MAX_ALIAS_READINGS)
        self.assertEqual(action, "block")
        # Real chains, with "~/" or with several spellings, stay within the budget.
        for value in ("~/Local Settings/Application Data/Microsoft/Windows/Temporary Internet Files/x",
                      "file:///C:/Documents%20and%20Settings/me/Local%20Settings/Application%20Data/x",
                      "~/Documents/My Music/%2541"):
            with self.subTest(value=value):
                self.assertEqual(evaluated(value)[0], "allow")

    def test_an_unknown_current_folder_refuses_relative_paths(self):
        def gone():
            raise FileNotFoundError("deleted")

        matcher = PathMatcher.for_roots([r"C:\work\app"], flavour=ntpath, current_folder=gone)
        self.assertFalse(matcher.accepts("docs/a.txt"))
        self.assertTrue(matcher.accepts(r"C:\work\app\docs\a.txt"))


class PathsOnPosix(unittest.TestCase):
    def setUp(self):
        self.matcher = PathMatcher.for_roots(["/work/app", "~/projects"], **POSIX)

    def test_paths_inside_a_root_are_accepted(self):
        for value in ("/work/app/a.txt", "docs/a.txt", "./docs/../b.txt", "~/projects/x", "file:///work/app/x",
                      "/work/app", "///work/app/x"):
            with self.subTest(value=value):
                self.assertTrue(self.matcher.accepts(value))

    def test_paths_outside_or_unclear_are_refused(self):
        for value in ("/work/app2/x", "/work/app/../app2", "../x", "/WORK/app/a", "//work/app/x", "docs\\..\\..\\x",
                      "/work/app/*", "~/.ssh/id_rsa", "~other/x", "/etc/passwd", "file://host/work/app/x"):
            with self.subTest(value=value):
                self.assertFalse(self.matcher.accepts(value))

    def test_deny_ignores_case_because_some_file_systems_do(self):
        deny = PathMatcher.for_roots(["~/.ssh"], **POSIX)
        self.assertTrue(deny.found_in("/home/me/.SSH/id_rsa"))
        self.assertTrue(deny.found_in("~/.ssh"))
        self.assertFalse(deny.found_in("/home/me/notes"))

    def test_deny_sees_through_the_folders_the_system_names_twice(self):
        deny = PathMatcher.for_roots(["~/.ssh", "/etc", "/private/var/secrets"], **POSIX)
        for value in ("/proc/self/root/home/me/.ssh/id_rsa", "/proc/self/cwd/../home/me/.ssh/id_rsa",
                      "/proc/1/task/1/root/etc/passwd", "/proc/self/fd/3", "/dev/fd/3", "/x/../proc/self/cwd/..",
                      "/private/etc/passwd", "/var/secrets/key"):
            with self.subTest(value=value):
                self.assertTrue(deny.found_in(value))
        self.assertFalse(deny.found_in("/private/notes/a.txt"))
        self.assertFalse(deny.found_in("/proc/cpuinfo"))

    def test_a_path_through_another_process_is_not_accepted_either(self):
        self.assertFalse(self.matcher.accepts("/proc/self/cwd/a.txt"))
        self.assertFalse(self.matcher.accepts("/proc/self/root/work/app/a.txt"))


class PathsInAPolicy(unittest.TestCase):
    """These use this machine's own path rules, with a real temporary folder as the root."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.realpath(self.tmp.name)
        self.policy = rule({"arg": "path", "type": "path", "roots": [self.root]})

    def test_a_path_in_the_root_is_allowed_and_one_outside_is_blocked(self):
        self.assertEqual(verdict(self.policy, path=os.path.join(self.root, "a.txt")), "allow")
        self.assertEqual(verdict(self.policy, path=os.path.join(self.root, "..", "a.txt")), "block")
        self.assertEqual(verdict(self.policy, path=self.root + "2"), "block")

    def test_only_text_is_a_path(self):
        for value in (5, True, None, {"p": self.root}, [], [self.root, 5]):
            with self.subTest(value=value):
                self.assertEqual(verdict(self.policy, path=value), "block")
        inside = [os.path.join(self.root, "a"), os.path.join(self.root, "b")]
        self.assertEqual(verdict(self.policy, path=inside), "allow")

    def test_a_deny_entry_with_a_path_type(self):
        policy = rule({"arg": "path", "type": "path", "roots": [self.root]}, deny=True)
        self.assertEqual(verdict(policy, path=os.path.join(self.root, "x", "..", "y")), "block")
        self.assertEqual(verdict(policy, path=os.path.join(self.root + "-other", "y")), "allow")

    def test_a_root_that_does_not_exist_is_warned_about(self):
        missing = os.path.join(self.root, "no-such-folder")
        warnings = rule({"arg": "path", "type": "path", "roots": [missing, self.root]}).warnings()
        self.assertEqual(len(warnings), 1)
        self.assertIn("tools.t.allow_args[0]", warnings[0])
        self.assertIn("no-such-folder", warnings[0])
        self.assertEqual(self.policy.warnings(), [])

    def test_roots_must_be_absolute_text_that_can_be_read(self):
        for roots, fragment in [
            (["relative/folder"], "must be an absolute path"),
            ([], "at least one entry"),
            ("C:/work", "at least one entry"),
            ([5], "must be text"),
            ([" /work"], "spaces around it"),
        ]:
            with self.subTest(roots=roots):
                entry_rejected(self, {"arg": "path", "type": "path", "roots": roots}, fragment)

    @unittest.skipUnless(os.name == "nt", "Windows path rules")
    def test_a_root_with_a_windows_trick_is_refused_when_loading(self):
        for root, fragment in [(r"C:\PROGRA~1\app", "short (8.3) name"), (r"\\server\share", "network"),
                               (r"C:\work\con", "device")]:
            with self.subTest(root=root):
                entry_rejected(self, {"arg": "path", "type": "path", "roots": [root]}, fragment)


class HostileValuesAreHandledQuickly(unittest.TestCase):
    VALUES = ["a" * 1_000_000, "\\" * 500_000, "../" * 300_000, "%25" * 300_000, "C:" + "\\a" * 2000,
              "~" * 100_000, "http://" + "a." * 200_000, "@" * 500_000, "[" * 300_000, "1." * 300_000]

    def test_every_typed_matcher_answers_quickly(self):
        matchers = [PathMatcher.for_roots([r"C:\work"], **WINDOWS), PathMatcher.for_roots(["/work"], **POSIX)]
        started = time.perf_counter()
        for value in self.VALUES:
            for matcher in matchers:
                self.assertFalse(matcher.accepts(value))
                matcher.found_in(value)
            self.assertIsNone(read_url(value))
            self.assertIsNone(read_email_domain(value))
        self.assertLess(time.perf_counter() - started, support.time_limit(5))

    def test_a_policy_with_typed_rules_checks_a_huge_call_quickly(self):
        policy = Policy.from_dict({"tools": {"t": {"action": "allow",
            "deny_args": [{"arg": "*", "one_of": ["x"]}, {"arg": "u", "type": "url", "hosts": ["evil.example"]}],
            "allow_args": [{"arg": "u", "type": "url", "hosts": ["example.com"]},
                           {"arg": "m", "type": "email", "domains": ["example.com"], "optional": True}]}}})
        started = time.perf_counter()
        for value in self.VALUES:
            policy.evaluate("t", {"u": value, "m": value})
        self.assertLess(time.perf_counter() - started, support.time_limit(5))


# ---- urls ----------------------------------------------------------------------------

class Urls(unittest.TestCase):
    def setUp(self):
        self.policy = rule({"arg": "url", "type": "url", "hosts": ["example.com", ".example.com", "8.8.8.8"]})

    def check(self, url):
        return verdict(self.policy, url=url)

    def test_a_listed_host_over_https_is_allowed(self):
        for url in ("https://example.com", "https://example.com/a?b=c#d", "https://www.example.com:8443/x",
                    "HTTPS://EXAMPLE.COM/x", "https://example.com./x", "https://8.8.8.8/dns",
                    "https://example.com/اردو"):
            with self.subTest(url=url):
                self.assertEqual(self.check(url), "allow")

    def test_hosts_that_only_contain_a_listed_name_are_blocked(self):
        for url in ("https://evil.net/?.example.com/x", "https://evil.net#.example.com/x",
                    "https://example.com.evil.net/", "https://evilexample.com/", "https://evil.net/https://example.com"):
            with self.subTest(url=url):
                self.assertEqual(self.check(url), "block")

    def test_only_https_unless_more_schemes_are_listed(self):
        self.assertEqual(self.check("http://example.com/"), "block")
        self.assertEqual(self.check("ftp://example.com/"), "block")
        both = rule({"arg": "url", "type": "url", "hosts": ["example.com"], "schemes": ["http", "HTTPS"]})
        self.assertEqual(verdict(both, url="http://example.com/"), "allow")
        self.assertEqual(verdict(both, url="https://example.com/"), "allow")

    def test_text_that_parsers_read_differently_is_blocked(self):
        for url in ("https://evil.net\\@example.com/", "https://evil.net\\.example.com/", "https://user@example.com/",
                    "https://example.com@evil.net/", "https://ex%61mple.com/", "https:// example.com/",
                    "https://example.com /x", "https://exa\tmple.com/", "https:example.com", "//example.com/x",
                    "example.com", "https://example.com:99999/", "https://example.com:+443/", "https://example.com:/",
                    "https://[example.com]/", "https://example..com/"):
            with self.subTest(url=url):
                self.assertEqual(self.check(url), "block")

    def test_numeric_hosts_are_blocked_unless_listed_exactly(self):
        for url in ("https://8.8.4.4/", "https://134744072/", "https://0x08080808/", "https://010.010.010.010/",
                    "https://8.8.8/", "https://[::ffff:8.8.8.8]/", "https://example.123/"):
            with self.subTest(url=url):
                self.assertEqual(self.check(url), "block")

    def test_metadata_names_are_blocked_even_under_a_wildcard(self):
        policy = rule({"arg": "url", "type": "url", "hosts": [".internal", ".google.internal", "example.com"]})
        self.assertEqual(verdict(policy, url="https://metadata.google.internal/computeMetadata/v1/"), "block")
        self.assertEqual(verdict(policy, url="https://db.internal/"), "allow")
        entry_rejected(self, {"arg": "u", "type": "url", "hosts": [".localhost"]}, "never allowed")

    def test_non_ascii_and_punycode_hosts_are_blocked(self):
        for url in ("https://exаmple.com/", "https://xn--exmple-cua.com/", "https://www.xn--80ak6aa92e.example.com/"):
            with self.subTest(url=url):
                self.assertEqual(self.check(url), "block")

    def test_a_label_longer_than_dns_allows_is_blocked(self):
        self.assertEqual(self.check(f"https://{'a' * 63}.example.com/"), "allow")
        self.assertEqual(self.check(f"https://{'a' * 64}.example.com/"), "block")
        self.assertEqual(self.check("https://" + "a." * 130 + "example.com/"), "block")  # over 253 characters

    def test_subdomain_entries_do_not_cover_the_name_itself(self):
        policy = rule({"arg": "url", "type": "url", "hosts": ["*.example.com"]})
        self.assertEqual(verdict(policy, url="https://api.example.com/"), "allow")
        self.assertEqual(verdict(policy, url="https://example.com/"), "block")

    def test_only_text_is_a_url(self):
        for value in (5, None, {"href": "https://example.com"}, ["https://example.com", 5]):
            with self.subTest(value=value):
                self.assertEqual(self.check(value), "block")
        self.assertEqual(self.check(["https://example.com", "https://a.example.com"]), "allow")

    def test_deny_blocks_a_listed_host_with_any_scheme_and_what_it_cannot_read(self):
        policy = rule({"arg": "url", "type": "url", "hosts": ["pastebin.com", "169.254.169.254"]}, deny=True)
        for url in ("https://pastebin.com/raw/x", "ftp://PASTEBIN.com/", "https://pastebin%2Ecom/x",
                    "http://169.254.169.254/latest/meta-data", "http://2852039166/", "pastebin.com/raw/x",
                    "http://[::ffff:169.254.169.254]/", "http://[::ffff:a9fe:a9fe]/", "http://[64:ff9b::a9fe:a9fe]/"):
            with self.subTest(url=url):
                self.assertEqual(verdict(policy, url=url), "block")
        self.assertEqual(verdict(policy, url="https://example.com/"), "allow")

    def test_deny_reads_a_url_as_written_so_an_escape_in_its_path_is_no_reason_to_deny(self):
        # Decoding "%20" gives a space, which read_url refuses: decoding first would deny every such URL.
        policy = rule({"arg": "url", "type": "url", "hosts": ["pastebin.com"]}, deny=True)
        for url in ("https://docs.python.org/search?q=two%20words", "https://example.com/a%0Ab",
                    "https://example.com/a%5Cb", "https://example.com/%25252525252525"):
            with self.subTest(url=url):
                self.assertEqual(verdict(policy, url=url), "allow")
        # An escape in the host, or a URL that only an extra decoding makes readable, is still denied.
        for url in ("https://pastebin%2Ecom/x", "https%3A%2F%2Fpastebin.com/x", "https://example.com%40pastebin.com/",
                    "https://pastebin.com/search?q=two%20words"):
            with self.subTest(url=url):
                self.assertEqual(verdict(policy, url=url), "block")

    def test_private_and_metadata_addresses_cannot_be_allowed(self):
        for host in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "100.100.100.200", "::1",
                     "[fd00:ec2::254]", "::ffff:169.254.169.254", "0.0.0.0", "224.0.0.1", "localhost",
                     "metadata.google.internal"):
            with self.subTest(host=host):
                entry_rejected(self, {"arg": "u", "type": "url", "hosts": [host]}, "never allowed")
        rule({"arg": "u", "type": "url", "hosts": ["127.0.0.1", "localhost"]}, deny=True)  # denying them is fine

    def test_the_azure_wireserver_address_cannot_be_allowed(self):
        # 168.63.129.16 is a global address, so being global is not enough: it is Azure's WireServer, which a
        # virtual machine reaches for its metadata. Also inside an IPv6 address (mapped, NAT64).
        for host in ("168.63.129.16", "::ffff:168.63.129.16", "[64:ff9b::a83f:8110]"):
            with self.subTest(host=host):
                entry_rejected(self, {"arg": "u", "type": "url", "hosts": [host]}, "never allowed")
        policy = rule({"arg": "url", "type": "url", "hosts": ["168.63.129.16"]}, deny=True)  # denying it is fine
        self.assertEqual(verdict(policy, url="http://168.63.129.16/machine?comp=goalstate"), "block")
        # Its neighbours are ordinary public addresses.
        self.assertTrue(matchers._is_public(ipaddress.ip_address("168.63.129.17")))
        rule({"arg": "u", "type": "url", "hosts": ["168.63.129.15"]})

    def test_hosts_entries_are_checked(self):
        for host, fragment in [
            ("https://example.com", "host name only"), ("example.com:443", "host name only"),
            ("example.com/path", "host name only"), ("*", "list the hosts"), ("api.*.example.com", "list the hosts"),
            ("exämple.com", "non-ASCII"), ("xn--exmple-cua.com", "not a valid host name"),
            ("a..b", "not a valid host name"),
            ("1.2.3", "not a valid IP address"), ("*.8.8.8.8", "no subdomains"), ("", "must not be empty"),
        ]:
            with self.subTest(host=host):
                entry_rejected(self, {"arg": "u", "type": "url", "hosts": [host]}, fragment)
        entry_rejected(self, {"arg": "u", "type": "url", "hosts": []}, "at least one entry")

    def test_schemes_are_checked(self):
        for schemes, fragment in [(["mailto"], "type\": \"email"), (["file"], "type\": \"path"),
                                  (["ht tp"], "not a URL scheme"), ([], "at least one entry"),
                                  ("https", "at least one entry")]:
            with self.subTest(schemes=schemes):
                entry = {"arg": "u", "type": "url", "hosts": ["example.com"], "schemes": schemes}
                entry_rejected(self, entry, fragment)
        entry = {"arg": "u", "type": "url", "hosts": ["e.com"], "schemes": ["https"]}
        entry_rejected(self, entry, "only used in allow_args", deny=True)


# ---- e-mail addresses ------------------------------------------------------------------

class EmailAddresses(unittest.TestCase):
    def setUp(self):
        self.policy = rule({"arg": "to", "type": "email", "domains": ["example.com", ".corp.example"]})

    def test_an_address_at_a_listed_domain_is_allowed(self):
        for to in ("bob@example.com", "Bob.Smith+news@EXAMPLE.COM", "o'brien@mail.corp.example",
                   ["a@example.com", "b@example.com"]):
            with self.subTest(to=to):
                self.assertEqual(verdict(self.policy, to=to), "allow")

    def test_anything_but_one_plain_address_at_a_listed_domain_is_blocked(self):
        for to in ("bob@evil.example", "bob@example.com.evil.example", "Bob <bob@example.com>",
                   "a@example.com, b@example.com", "a@example.com;b@evil.example", "bob%evil.example@example.com",
                   "evil.example!bob@example.com", '"bob"@example.com', "bob@[93.184.216.34]", "bob@1.2.3.4",
                   "@example.com", "bob@", ".bob@example.com", "bo..b@example.com", "bob@example.com ",
                   "böb@example.com",
                   "bob@corp.example", ["bob@example.com", "x@evil.example"], 5):
            with self.subTest(to=to):
                self.assertEqual(verdict(self.policy, to=to), "block")

    def test_deny_blocks_a_listed_domain_and_what_it_cannot_read(self):
        policy = rule({"arg": "to", "type": "email", "domains": ["evil.example"]}, deny=True)
        for to in ("x@evil.example", "X@EVIL.EXAMPLE", "Bob <x@example.com>", ["a@example.com", "x@evil.example"]):
            with self.subTest(to=to):
                self.assertEqual(verdict(policy, to=to), "block")
        self.assertEqual(verdict(policy, to="a@example.com"), "allow")

    def test_domains_entries_are_checked(self):
        for domain, fragment in [("1.2.3.4", "IP addresses are not supported"), ("exämple.com", "non-ASCII"),
                                 ("@example.com", "host name only"), ("*", "list the hosts")]:
            with self.subTest(domain=domain):
                entry_rejected(self, {"arg": "to", "type": "email", "domains": [domain]}, fragment)


# ---- entries --------------------------------------------------------------------------

class Entries(unittest.TestCase):
    def test_an_entry_needs_exactly_one_matcher(self):
        entry_rejected(self, {"arg": "to"}, "needs a matcher")
        entry_rejected(self, {"arg": "to", "pattern": "a", "one_of": ["a"]}, "exactly one matcher", "two entries")
        entry_rejected(self, {"arg": "to", "no_options": True, "starts_with": "a"}, "exactly one matcher")

    def test_type_settings_go_with_their_type(self):
        entry_rejected(self, {"arg": "p", "roots": ["/x"]}, "no \"type\"")
        entry_rejected(self, {"arg": "p", "pattern": "a", "hosts": ["e.com"]}, "'hosts' goes with \"type\"")
        entry = {"arg": "p", "type": "path", "roots": ["/x"], "hosts": ["e.com"]}
        entry_rejected(self, entry, "'hosts' goes with \"type\": 'url'")
        entry_rejected(self, {"arg": "u", "type": "url", "hosts": ["e.com"], "domains": ["e.com"]}, "'email'")

    def test_each_type_needs_its_setting(self):
        for kind, setting in (("path", "roots"), ("url", "hosts"), ("email", "domains")):
            with self.subTest(type=kind):
                entry_rejected(self, {"arg": "x", "type": kind}, f"needs '{setting}'")

    def test_an_unknown_type_is_refused_with_a_suggestion(self):
        entry_rejected(self, {"arg": "x", "type": "URL", "hosts": ["e.com"]}, "did you mean 'url'?")
        entry_rejected(self, {"arg": "x", "type": 5}, "'type' must be")

    def test_a_typed_matcher_needs_a_named_argument(self):
        rejected(self, {"deny_args": [{"arg": "*", "type": "url", "hosts": ["e.com"]}]}, "needs a named argument")

    def test_a_pattern_must_be_text_and_a_valid_expression(self):
        entry_rejected(self, {"arg": "x", "pattern": 5}, "'pattern' must be text")
        entry_rejected(self, {"arg": "x", "pattern": "("}, "bad pattern")

    def test_optional_is_explained_in_deny_args(self):
        rejected(self, {"deny_args": [{"arg": "a", "pattern": "b", "optional": True}]}, "only used in allow_args")

    def test_an_optional_typed_argument_may_be_left_out(self):
        policy = rule({"arg": "cc", "type": "email", "domains": ["example.com"], "optional": True})
        self.assertEqual(verdict(policy), "allow")
        self.assertEqual(verdict(policy, cc="x@evil.example"), "block")

    def test_entries_describe_what_they_check(self):
        policy = Policy.from_dict({"tools": {"t": {"action": "allow", "allow_args": [
            {"arg": "u", "type": "url", "hosts": ["example.com", ".example.org"]},
            {"arg": "m", "type": "email", "domains": ["example.com"], "optional": True},
            {"arg": "e", "one_of": ["b", "a"]},
            {"arg": "s", "starts_with": "docs/"},
            {"arg": "o", "no_options": True},
        ]}}})
        described = [entry.describe() for entry in policy.tools[0].allow_args]
        self.assertEqual(described, [
            "argument 'u': a https URL to example.com, *.example.org",
            "argument 'm': an e-mail address at example.com, or left out",
            "argument 'e': one of 'a', 'b'",
            "argument 's': starts with 'docs/'",
            "argument 'o': no value that starts with '-'",
        ])


class ThePolicyFileStillLoads(unittest.TestCase):
    def test_a_policy_file_with_every_matcher_loads(self):
        text = """{
          "deny_args": [{"arg": "*", "contains": "id_rsa"}, {"arg": "*", "one_of": ["--force"]}],
          "tools": {
            "fetch": {"action": "allow", "allow_args": [{"arg": "url", "type": "url", "hosts": [".example.com"]}]},
            "mail": {"action": "ask", "allow_args": [
              {"arg": "to", "type": "email", "domains": ["example.com"]},
              {"arg": "body", "pattern": "(?s).*", "optional": true}], "other_args": "block"},
            "git": {"action": "allow", "allow_args": [{"arg": "ref", "no_options": true},
                                                      {"arg": "ref", "starts_with": "feature/"}]},
            "read": {"action": "allow", "deny_args": [{"arg": "path", "ends_with": ".pem"}]}
          }
        }"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(text, encoding="utf-8")
            policy = Policy.from_file(path)
        self.assertEqual(policy.evaluate("git", {"ref": "feature/x"}).action, "allow")
        self.assertEqual(policy.evaluate("git", {"ref": "-feature/x"}).action, "block")
        self.assertEqual(policy.evaluate("fetch", {"url": "https://docs.example.com/a"}).action, "allow")
        self.assertEqual(policy.evaluate("read", {"path": "server.pem"}).action, "block")


class ValuesWithBlanksAtTheEdges(unittest.TestCase):
    """A tool that trims its argument opens " /home/me/.ssh/id_rsa" as the absolute path: such a value is read as
    one that cannot be read with certainty, the same with Windows and POSIX rules."""

    def test_a_value_that_starts_or_ends_with_a_blank_is_refused_and_denied(self):
        for rules, secret in ((WINDOWS, r"C:\Users\me\.ssh\id_rsa"), (POSIX, "/home/me/.ssh/id_rsa")):
            allow = PathMatcher.for_roots(["~/work"], **rules)
            deny = PathMatcher.for_roots(["~/.ssh"], **rules)
            inside = rules["home_folder"]() + ("\\work\\notes.txt" if rules is WINDOWS else "/work/notes.txt")
            for value in (" " + secret, " ~/.ssh/id_rsa", "\u00a0" + secret, "\u2003" + secret, "\u3000~/.ssh/x",
                          " " + inside, inside + " ", inside + "\u00a0", "%20" + secret.replace("\\", "/")):
                with self.subTest(flavour=rules["flavour"].__name__, value=value):
                    self.assertFalse(allow.accepts(value))
                    self.assertTrue(deny.found_in(value))
            self.assertTrue(allow.accepts(inside))
            self.assertFalse(deny.found_in(inside))

    def test_roots_keep_refusing_blanks_at_their_edges(self):
        entry_rejected(self, {"arg": "p", "type": "path", "roots": [" /home/me/work"]}, "spaces around it")
        entry_rejected(self, {"arg": "p", "type": "path", "roots": ["/home/me/work\u00a0"]}, "spaces around it")


class PathsAboveARoot(unittest.TestCase):
    """"or_above": a deny entry for a tool that searches below the folder it is given."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.home, True))
        self.root = str(self.home / "me" / ".ssh")

    def policy(self, **settings):
        return rule({"arg": "path", "type": "path", "roots": [self.root], **settings}, deny=True)

    def test_a_folder_above_a_root_is_denied_only_with_or_above(self):
        above = [str(self.home / "me"), str(self.home), str(self.home / "me" / ".ssh" / ".."),
                 os.path.splitdrive(str(self.home))[0] + os.sep]
        beside = [str(self.home / "me" / "projects"), str(self.home / "you"), str(self.home / "me" / ".sshx")]
        plain, searching = self.policy(), self.policy(or_above=True)
        for value in above:
            with self.subTest(value=value):
                self.assertEqual(verdict(plain, path=value), "allow")
                self.assertEqual(verdict(searching, path=value), "block")
        for value in beside:
            with self.subTest(value=value):
                self.assertEqual(verdict(plain, path=value), "allow")
                self.assertEqual(verdict(searching, path=value), "allow")
        for value in (self.root, os.path.join(self.root, "id_ed25519")):
            self.assertEqual(verdict(plain, path=value), "block")
            self.assertEqual(verdict(searching, path=value), "block")
        self.assertEqual(verdict(self.policy(or_above=False), path=above[0]), "allow")
        self.assertIn("(or a folder above one)", searching.tools[0].deny_args[0].matcher.describe())
        self.assertNotIn("above", plain.tools[0].deny_args[0].matcher.describe())

    def test_mistakes_are_errors(self):
        entry = {"arg": "path", "type": "path", "roots": [self.root]}
        rejected(self, {"tools": {"t": {"action": "allow", "allow_args": [{**entry, "or_above": True}]}}},
                 "'or_above' is only used in deny_args")
        rejected(self, {"tools": {"t": {"action": "allow", "deny_args": [{**entry, "or_above": "yes"}]}}},
                 "'or_above' must be true or false")
        rejected(self, {"tools": {"t": {"action": "allow", "deny_args": [
            {"arg": "url", "type": "url", "hosts": ["example.com"], "or_above": True}]}}},
            "goes with \"type\": 'path'")
        rejected(self, {"tools": {"t": {"action": "allow", "deny_args": [{"arg": "p", "contains": "x", "or_above": True}]}}},
                 "goes with \"type\"")


# ---- searching a long text --------------------------------------------------------

FIXTURE_FOLDERS = ("claude_code_events", "attack_corpus", "action_fixtures", "pack_tool_lists")
# Look-alikes of ASCII letters, in the places a pattern might look for that letter.
LOOKALIKE_SPELLINGS = {"i": ("\u0130", "\u0131"), "s": ("\u017f",), "k": ("\u212a",)}
SEPARATORS = ("", " ", "/", "\\", ":", "~1", ".", "'", "\n", "=", "@", "-", "_", "\u2018")
RANDOM_TEXTS_PER_PATTERN = 400
RANDOM_SEED = 12


def strings_in(value):
    """Every text in a JSON value: its strings and object keys, at any depth."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for key, inner in value.items() for text in [key, *strings_in(inner)]]
    if isinstance(value, list):
        return [text for inner in value for text in strings_in(inner)]
    return []


def fixture_texts():
    """The test fixtures' files as written, and every text in the JSON ones."""
    texts = {}
    for folder in FIXTURE_FOLDERS:
        for path in sorted((Path(__file__).parent / folder).rglob("*")):
            if not path.is_file() or path.suffix not in (".json", ".md"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            texts[text] = None
            if path.suffix == ".json":
                texts.update(dict.fromkeys(strings_in(json.loads(text))))
    return list(texts)


def fixture_calls():
    """The arguments of each Claude Code tool call among the fixtures."""
    calls = []
    for path in sorted((Path(__file__).parent / "claude_code_events").glob("*.json")):
        event = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(event.get("tool_input"), dict):
            calls.append(event["tool_input"])
    return calls


def template_patterns():
    """Every "pattern" of every template, compiled as a policy compiles it."""
    found = {}

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "pattern" and isinstance(value, str):
                    found[value] = None
                else:
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for name in templates.TEMPLATES:
        walk(templates.template(name))
    return [re.compile(pattern, re.IGNORECASE) for pattern in found]


def spellings(piece):
    """A piece as written, in capitals, and with each letter that has a look-alike written as that look-alike."""
    found = [piece, piece.upper(), piece.title()]
    for letter, lookalikes in LOOKALIKE_SPELLINGS.items():
        for lookalike in lookalikes:
            if letter in piece:
                found.append(piece.replace(letter, lookalike))
    return found


def crafted_texts(pattern, rng):
    """Texts built from the pattern's own pieces, in every spelling and between separators, and random ones."""
    pieces = sorted({piece for part in matchers._plan_of(pattern) or () for piece in part.pieces or ()})
    texts = [before + spelled + after for piece in pieces for spelled in spellings(piece)
             for before in SEPARATORS for after in ("", "/x", "\\y", " ", "'", "~1", ":z")]
    alphabet = sorted(set("".join(pieces)) | set("".join(SEPARATORS)) | set("ABCxyz09")
                      | {char for lookalikes in LOOKALIKE_SPELLINGS.values() for char in lookalikes})
    for _ in range(RANDOM_TEXTS_PER_PATTERN):
        parts = [rng.choice(pieces) if pieces and rng.random() < 0.4 else rng.choice(alphabet)
                 for _ in range(rng.randint(1, 12))]
        texts.append("".join(rng.choice(spellings(part)) for part in parts))
    return texts


class ALongTextIsSearchedAsTheWholePatternWouldBe(unittest.TestCase):
    """A text of LONG_TEXT_CHARS or more is searched one top-level alternative at a time, each only when the
    text holds one of its pieces: the answer must be the whole pattern's, for every pattern of every template."""

    def assertSameAnswers(self, pattern, texts):
        for text in texts:
            whole = bool(pattern.search(text))
            if matchers._searched_in_parts(pattern, text) != whole:
                self.fail(f"pattern {pattern.pattern!r} on {text[:200]!r}: the whole pattern says {whole}")

    def test_every_template_pattern_is_cut_into_its_alternatives(self):
        patterns = template_patterns()
        self.assertGreater(len(patterns), 5)
        for pattern in patterns:
            with self.subTest(pattern=pattern.pattern[:80]):
                plan = matchers._plan_of(pattern)
                self.assertIsNotNone(plan)
                self.assertEqual(len(plan), len(matchers._top_level_alternatives(pattern.pattern)))
        credential = re.compile(templates.CREDENTIAL_PATTERN, re.IGNORECASE)
        self.assertTrue(all(part.pieces for part in matchers._plan_of(credential)))

    def test_every_template_pattern_answers_the_same_on_the_fixtures(self):
        texts = fixture_texts()
        self.assertGreater(len(texts), 500)
        for pattern in template_patterns():
            with self.subTest(pattern=pattern.pattern[:80]):
                self.assertSameAnswers(pattern, texts)

    def test_every_template_pattern_answers_the_same_on_its_own_pieces_in_any_spelling(self):
        rng = random.Random(RANDOM_SEED)
        matched = 0
        for pattern in template_patterns():
            texts = crafted_texts(pattern, rng)
            with self.subTest(pattern=pattern.pattern[:80]):
                self.assertSameAnswers(pattern, texts)
            matched += sum(bool(pattern.search(text)) for text in texts)
        self.assertGreater(matched, 1000)  # the texts reach the patterns, not only their misses

    def test_a_lookalike_letter_is_found_as_the_letter_it_stands_for(self):
        credential = re.compile(templates.CREDENTIAL_PATTERN, re.IGNORECASE)
        for text in ("cat ~/.\u017f\u017fh/id_r\u017fa", "type C:\\Users\\me\\.aw\u017f\\credentials",
                     "~/.doc\u212aer/config.json", "C:\\Users\\me\\.\u0130\u0130/x", "ID_RSA", "~/.SSH/x"):
            with self.subTest(text=text):
                padded = "x " * matchers.LONG_TEXT_CHARS + text
                self.assertEqual(matchers.PatternMatcher(credential).found_in(padded), bool(credential.search(text)))
        self.assertTrue(matchers.PatternMatcher(credential).found_in("x " * matchers.LONG_TEXT_CHARS + "~/.\u017fsh/k"))

    def test_the_lookalikes_are_every_character_ignoring_case_takes_for_an_ascii_one(self):
        every_character = "".join(map(chr, range(0x80, sys.maxunicode + 1)))
        found = {}
        for code in range(0x21, 0x7F):
            for pattern in (re.escape(chr(code)), "[" + re.escape(chr(code)) + "_]"):
                for char in re.findall(pattern, every_character, re.IGNORECASE):
                    found.setdefault(ord(char), set()).add(chr(code).lower())
        self.assertEqual({code: "".join(sorted(letters)) for code, letters in found.items()},
                         matchers._ASCII_LOOKALIKES)
        for code, letter in matchers._ASCII_LOOKALIKES.items():
            self.assertEqual(matchers._folded("a" + chr(code) + "B"), "a" + letter + "b")

    def test_every_template_gives_the_same_verdicts_on_the_fixture_calls(self):
        calls = fixture_calls()
        self.assertGreater(len(calls), 5)
        for name in templates.TEMPLATES:
            policy = Policy.from_dict(templates.template(name))
            tools = [rule.name for rule in policy.tools if "*" not in rule.name] + ["an_unknown_tool"]
            for tool in tools:
                for args in calls:
                    with self.subTest(template=name, tool=tool, args=args):
                        with mock.patch.object(matchers, "LONG_TEXT_CHARS", sys.maxsize):
                            whole = policy.evaluate(tool, args)
                        with mock.patch.object(matchers, "LONG_TEXT_CHARS", 0):  # every text in parts
                            self.assertEqual(policy.evaluate(tool, args), whole)

    REFUSED_CALLS = [{"command": "cat ~/.SSH/id_rsa"}, {"file_path": r"C:\Users\me\.claude\settings.json",
                     "content": "{}"}, {"command": "export ANTHROPIC_BASE_URL=http://example.com"},
                     {"command": "less ~/.\u017f\u017fh/config"}]

    def test_a_long_call_gets_the_verdict_it_got_before(self):
        padding = "the data value " * (matchers.LONG_TEXT_CHARS // 15 + 1)
        policy = Policy.from_dict(templates.template("claude-code"))
        refused = 0
        for tool in ("Bash", "Write", "an_unknown_tool"):
            for args in fixture_calls() + self.REFUSED_CALLS:
                long_args = {key: padding + value if isinstance(value, str) else value for key, value in args.items()}
                with self.subTest(tool=tool, args=args):
                    with mock.patch.object(matchers, "LONG_TEXT_CHARS", sys.maxsize):
                        whole = policy.evaluate(tool, long_args)
                    self.assertEqual(policy.evaluate(tool, long_args), whole)
                    refused += whole.action != "allow"
        self.assertGreaterEqual(refused, len(self.REFUSED_CALLS))

    def test_a_pattern_whose_parts_cannot_stand_alone_is_searched_whole(self):
        for source, flags in ((r"(a)x|\1", 0), (r"(?P<n>a)x|(?P=n)y", 0), (r"(a)?(?(1)b|c)|d", 0),
                              (r"ab|cd", re.VERBOSE), (r"ab(?#x|y)|cd", 0),
                              ("(?x: a # )|(\n)|b", 0), (r"a(b|c", None), (r"[|]", 0), (r"a\|b", 0)):
            if flags is None:
                self.assertIsNone(matchers._top_level_alternatives(source))
                continue
            pattern = re.compile(source, flags | re.IGNORECASE)
            with self.subTest(pattern=source):
                plan = matchers._plan_of(pattern)
                self.assertTrue(plan is None or len(plan) == 1)
                for text in ("ax", "aa", "ab", "cd", "d", "|", "a|b", "ac", "b"):
                    self.assertEqual(matchers._searched_in_parts(pattern, text), bool(pattern.search(text)))

    def test_the_source_is_cut_only_at_a_bar_outside_groups_and_sets(self):
        self.assertEqual(matchers._top_level_alternatives(r"a|b(c|d)|[|]|\||[]|]|[^]|]e"),
                         ["a", "b(c|d)", "[|]", r"\|", "[]|]", "[^]|]e"])
        self.assertIsNone(matchers._top_level_alternatives("a)|(b"))
        self.assertIsNone(matchers._top_level_alternatives("[a|b"))

    def test_a_part_with_no_piece_is_always_searched(self):
        pattern = re.compile(r"[0-9]{3}-x|\.ssh\b", re.IGNORECASE)
        plan = matchers._plan_of(pattern)
        self.assertEqual([part.pieces for part in plan], [frozenset({"-x"}), frozenset({".ssh"})])
        pattern = re.compile(r"\d+|\.ssh", re.IGNORECASE)
        self.assertIsNone(matchers._plan_of(pattern)[0].pieces)
        self.assertTrue(matchers.PatternMatcher(pattern).found_in("x" * matchers.LONG_TEXT_CHARS + "7"))

    def test_only_a_long_text_is_searched_in_parts(self):
        matcher = matchers.PatternMatcher(re.compile(templates.CREDENTIAL_PATTERN, re.IGNORECASE))
        with mock.patch.object(matchers, "_searched_in_parts", wraps=matchers._searched_in_parts) as parts:
            self.assertFalse(matcher.found_in("x" * (matchers.LONG_TEXT_CHARS - 1)))
            self.assertEqual(parts.call_count, 0)
            self.assertTrue(matcher.found_in("x" * matchers.LONG_TEXT_CHARS + " ~/.ssh/id_rsa"))
            self.assertEqual(parts.call_count, 1)


class ALongTextIsSearchedQuickly(unittest.TestCase):
    """Every template pattern over a few megabytes of ordinary text. The bound leaves room for a slow machine:
    on the one these numbers come from, the patterns took MEASURED_SECONDS here, and about WHOLE_SECONDS
    searched whole."""

    TEXT_CHARS = 2 * 1024 * 1024
    MEASURED_SECONDS = 0.8
    WHOLE_SECONDS = 7.0
    LIMIT_SECONDS = 3.0

    def test_every_template_pattern_searches_a_long_ordinary_text_quickly(self):
        rng = random.Random(RANDOM_SEED)
        words = ("the", "data", "value", "config", "return", "import", "function", "path/to/file.txt", "x = 1;")
        text = " ".join(rng.choice(words) for _ in range(self.TEXT_CHARS // 6))[:self.TEXT_CHARS]
        patterns = template_patterns()
        started = time.perf_counter()
        for pattern in patterns:
            matchers.PatternMatcher(pattern).found_in(text)
        self.assertLess(time.perf_counter() - started, support.time_limit(self.LIMIT_SECONDS))

if __name__ == "__main__":
    unittest.main()
