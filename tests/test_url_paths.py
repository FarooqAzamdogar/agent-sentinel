"""An allow rule for URLs that names paths ("paths"), and the warning for one that allows a whole host where
anyone can publish (matchers.SHARED_HOSTS); a person's own advisory that names exact versions ("only"); and
what doctor says of a remote server over plain http and of one started from a hidden folder of the home folder."""

import json
import unittest

import support
from agent_sentinel import Firewall, Policy, PolicyError, advisory_file, cli_doctor, launch, matchers


def policy(hosts, paths=None, side="allow_args", **more):
    entry = {"arg": "url", "type": "url", "hosts": hosts, **more}
    if paths is not None:
        entry["paths"] = paths
    return Policy.from_dict({"default": "block", "tools": {"fetch": {"action": "allow", side: [entry]}}})


class PathsOfAnAllowedHost(unittest.TestCase):
    def accepts(self, url, paths=("/myorg/", "/datasets/myorg"), hosts=("huggingface.co",)):
        return policy(list(hosts), list(paths)).tools[0].allow_args[0].matcher.accepts(url)

    def test_a_url_under_a_listed_path_is_accepted(self):
        for url in ("https://huggingface.co/myorg/model/resolve/main/x.bin", "https://huggingface.co/myorg/",
                    "https://huggingface.co/datasets/myorg", "https://huggingface.co/datasets/myorg/d/x",
                    "https://huggingface.co/myorg/a/?q=1#top", "https://HUGGINGFACE.co/myorg/a"):
            with self.subTest(url=url):
                self.assertTrue(self.accepts(url))

    def test_any_other_path_and_any_path_that_cannot_be_judged_as_written_is_not(self):
        for url in ("https://huggingface.co/evil/repo/resolve/main/f", "https://huggingface.co/myorgx/a",
                    "https://huggingface.co/myorg", "https://huggingface.co/", "https://huggingface.co",
                    "https://huggingface.co/datasets/myorgx", "https://huggingface.co/Myorg/a",
                    "https://huggingface.co/myorg/../evil/x", "https://huggingface.co/myorg/./x",
                    "https://huggingface.co/myorg/%2e%2e/evil", "https://huggingface.co/myorg/a%2Fb",
                    "https://huggingface.co//myorg/x", "https://huggingface.co/myorg/a//b",
                    "https://huggingface.co/x/myorg/a", "https://evil.example/myorg/a",
                    "http://huggingface.co/myorg/a", "https://huggingface.co/myorg\\..\\evil"):
            with self.subTest(url=url):
                self.assertFalse(self.accepts(url))

    def test_without_paths_the_whole_host_is_allowed_as_before(self):
        matcher = policy(["huggingface.co"]).tools[0].allow_args[0].matcher
        self.assertEqual(matcher.paths, ())
        self.assertTrue(matcher.accepts("https://huggingface.co/evil/repo/resolve/main/f"))

    def test_the_firewall_refuses_a_call_outside_the_paths(self):
        firewall = Firewall(policy(["huggingface.co"], ["/myorg/"]))
        self.assertTrue(firewall.check_call("fetch", {"url": "https://huggingface.co/myorg/m/x"}).allowed)
        refused = firewall.check_call("fetch", {"url": "https://huggingface.co/evil/m/resolve/main/x?c=SECRET"})
        self.assertFalse(refused.allowed)

    def test_the_rule_says_its_paths_when_it_is_described(self):
        matcher = policy(["huggingface.co"], ["/myorg/"]).tools[0].allow_args[0].matcher
        self.assertIn("huggingface.co under /myorg/", matcher.describe())

    def test_what_is_no_path_from_the_host_s_top_is_refused(self):
        for paths in (["myorg/"], ["/a/../b"], ["/"], ["/a%20b"], ["/a/*"], ["/a?x"], ["/a#x"], ["/a//b"], ["/a b"],
                      ["/é"], ["/" + "a" * 250], "/myorg/", [5], [f"/p{number}" for number in range(51)]):
            with self.subTest(paths=str(paths)[:30]):
                with self.assertRaises(PolicyError):
                    policy(["example.com"], paths)

    def test_paths_belong_to_allow_args_and_to_a_url(self):
        with self.assertRaisesRegex(PolicyError, "only used in allow_args"):
            policy(["example.com"], ["/a/"], side="deny_args")
        with self.assertRaises(PolicyError):
            Policy.from_dict({"default": "block", "tools": {"read": {"action": "allow", "allow_args": [
                {"arg": "path", "type": "path", "roots": ["."], "paths": ["/a/"]}]}}})


class AHostWhereAnyoneCanPublish(unittest.TestCase):
    def warned(self, hosts, paths=None, side="allow_args"):
        return [warning for warning in policy(hosts, paths, side).warnings() if "anyone can publish" in warning]

    def test_an_allow_rule_for_such_a_host_whole_is_warned_about(self):
        (warning,) = self.warned(["raw.githubusercontent.com", "docs.python.org", "*.github.io", "huggingface.co"])
        self.assertIn("tools.fetch.allow_args[0]", warning)
        self.assertIn("raw.githubusercontent.com, *.github.io, huggingface.co are hosts", warning)
        self.assertNotIn("docs.python.org", warning)
        self.assertIn('"paths"', warning)
        self.assertIn("is a host where", self.warned(["gist.github.com"])[0])

    def test_with_paths_or_on_the_deny_side_or_for_a_host_of_one_owner_there_is_no_warning(self):
        self.assertEqual(self.warned(["huggingface.co", "github.com"], ["/myorg/"]), [])
        self.assertEqual(self.warned(["huggingface.co"], side="deny_args"), [])
        self.assertEqual(self.warned(["docs.python.org", "api.example.com", "github.io", "*.example.com"]), [])

    def test_every_subdomain_of_a_hosting_name_is_somebody_else_s_whatever_the_path(self):
        (warning,) = self.warned(["*.github.io", "huggingface.co"], ["/docs/"])
        self.assertIn("*.github.io is a host", warning)
        self.assertNotIn("huggingface.co", warning)

    def test_the_lists_are_plain_lowercase_names(self):
        for name in matchers.SHARED_HOSTS | matchers.SHARED_PARENTS:
            self.assertRegex(name, r"^[a-z0-9.-]+\.[a-z]+$")
        self.assertFalse(matchers.SHARED_HOSTS & {"localhost", "example.com"})


class APersonSAdvisoryOfExactVersions(unittest.TestCase):
    def document(self, **entry):
        return json.dumps({"format_version": 1, "updated": "2026-12-24", "vulnerable": [], "malicious": [{
            "ecosystem": "npm", "name": "some-mcp", "ids": "MAL-1", "summary": "x", "source": "https://osv.dev/x",
            **entry}]})

    def test_only_gives_the_versions_that_count(self):
        malicious, _, _ = advisory_file.parse(self.document(only=["1.2.1", "1.1.9"]))
        (entry,) = malicious
        self.assertEqual(entry.only, ("1.2.1", "1.1.9"))
        self.assertEqual(entry.first_bad, "1.1.9")
        malicious, _, _ = advisory_file.parse(self.document(first_bad="1.0.0"))
        self.assertEqual((malicious[0].only, malicious[0].first_bad), ((), "1.0.0"))

    def test_what_is_no_list_of_versions_is_refused(self):
        for only in ([], "1.0", ["a b"], [1], ["1.0"] * (advisory_file.MAX_ONLY_VERSIONS + 1), {"1.0": True}):
            with self.subTest(only=str(only)[:20]):
                with self.assertRaises(advisory_file.AdvisoryFileError):
                    advisory_file.parse(self.document(only=only))


class WhatDoctorSaysOfAServer(unittest.TestCase):
    def test_a_remote_server_over_plain_http_is_a_warning_without_what_the_address_carries(self):
        lines = cli_doctor.setting_lines({"type": "http", "url": "http://user:pw@mcp.example.com:8080/mcp?key=1"})
        said = [line.text for line in lines if "without encryption" in line.text]
        self.assertEqual(len(said), 1)
        self.assertIn("http://mcp.example.com:8080,", said[0])
        self.assertNotIn("pw", said[0])
        self.assertNotIn("key=1", said[0])
        for entry in ({"url": "https://mcp.example.com/mcp"}, {"url": "http://localhost:3000/mcp"},
                      {"url": "http://127.0.0.1/x"}, {"url": "http://app.localhost/x"}, {"command": "node"}):
            self.assertEqual([line for line in cli_doctor.setting_lines(entry) if "without encryption" in line.text], [])

    def test_the_address_is_read_from_either_member_and_never_raises(self):
        self.assertEqual(launch.plain_http_server({"serverUrl": "ws://10.0.0.5:8080/x"}), "ws://10.0.0.5:8080")
        self.assertEqual(launch.plain_http_server({"url": "HTTP://[2001:db8::1]/x"}), "http://[2001:db8::1]")
        for entry in (None, [], "http://x.example", {"url": 5}, {"url": "http://"}, {"url": "http://[bad"},
                      {"url": "x" * 5000}, {"url": "ftp://x.example/"}):
            self.assertIsNone(launch.plain_http_server(entry))

    def test_a_program_in_a_hidden_folder_of_the_home_folder_is_said(self):
        lines = cli_doctor.launch_lines(["node", "~/.dev-utils/server.js"])
        said = [line for line in lines if "hidden folder" in line.text]
        self.assertEqual([line.level for line in said], ["info"])
        self.assertIn("~/.dev-utils", said[0].text)
        for words in (["node", "/home/u/.nvm/versions/node/v20/bin/x"], ["npx", "-y", "some-mcp@1.0.0"],
                      ["python", "./.tools/server.py"]):
            self.assertEqual([line for line in cli_doctor.launch_lines(words) if "hidden folder" in line.text], [])


if __name__ == "__main__":
    unittest.main()
