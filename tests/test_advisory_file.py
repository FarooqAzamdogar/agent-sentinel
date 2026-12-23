"""advisory_file.py and `agent-sentinel advisories`: a person's own additions to the built-in list of package
advisories, read from advisories.json in agent-sentinel's folder, and made from OSV records."""

import json
import os
import unittest
from unittest import mock

from cli_support import IsolatedHomeTest, run_cli
from agent_sentinel import advisories, advisory_file, cli_doctor, home
from agent_sentinel.launch import advisory_findings, runner_package

ENTRY = {"ecosystem": "npm", "name": "shady-mcp", "first_bad": "1.4.1", "ids": "MAL-2026-99999",
         "summary": "Malicious code in shady-mcp", "source": "https://example.com/adv/1"}
FIXED = {"ecosystem": "PyPI", "name": "Files_MCP", "fixed": "2.1.0", "ids": "CVE-2026-0001",
         "summary": "Path traversal", "source": "https://example.com/adv/2"}
OSV = [
    {"id": "MAL-2026-99999", "summary": "Malicious code in shady-mcp (npm)",
     "affected": [{"package": {"ecosystem": "npm", "name": "shady-mcp"}, "versions": ["1.4.2", "1.4.1"]}],
     "references": [{"type": "WEB", "url": "https://example.com/web"},
                    {"type": "ADVISORY", "url": "https://example.com/adv/1"}]},
    {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-0001"], "summary": "Path traversal in files-mcp",
     "affected": [{"package": {"ecosystem": "PyPI", "name": "Files_MCP"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.1.0"},
                                                                {"introduced": "3.0.0"}, {"fixed": "3.0.4"}]},
                              {"type": "GIT", "events": [{"introduced": "abc"}]}]},
                  {"package": {"ecosystem": "Go", "name": "x/y"}}]},
    {"id": "GHSA-dddd-eeee-ffff", "summary": "No fix yet",
     "affected": [{"package": {"ecosystem": "npm", "name": "unfixed-mcp"},
                   "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}]}]}]},
]


def document(**parts):
    return {"format_version": 1, "updated": "2026-12-23", **parts}


def levels(*words):
    return [level for level, _ in advisory_findings(runner_package(list(words)))]


class OwnFileTest(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        self.own = self.folder / "sentinel-home"
        self.own.mkdir()
        patch = mock.patch.dict(os.environ, {home.ENV_VAR: str(self.own)})
        patch.start()
        self.addCleanup(patch.stop)
        advisory_file._CACHE.clear()
        self.addCleanup(advisory_file._CACHE.clear)
        self.file = self.own / advisory_file.FILE_NAME

    def put(self, content):
        self.file.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        advisory_file._CACHE.clear()  # a write within the clock's own step keeps the file's time


class TheFileIsReadStrictly(OwnFileTest):
    def test_no_file_is_no_problem_and_adds_nothing(self):
        loaded = advisory_file.load()
        self.assertEqual((loaded.present, loaded.problem, loaded.entries), (False, None, 0))
        self.assertEqual(advisory_file.malicious(), advisories.MALICIOUS)
        self.assertEqual(advisory_file.vulnerable(), advisories.VULNERABLE)

    def test_a_file_in_order_adds_its_entries_after_the_built_in_ones(self):
        self.put(document(malicious=[ENTRY], vulnerable=[FIXED]))
        loaded = advisory_file.load()
        self.assertEqual((loaded.present, loaded.problem, loaded.updated, loaded.entries), (True, None, "2026-12-23", 2))
        self.assertEqual(advisory_file.malicious()[:len(advisories.MALICIOUS)], advisories.MALICIOUS)
        added = advisory_file.vulnerable()[-1]
        self.assertEqual((added.ecosystem, added.name, added.fixed), ("pypi", "files-mcp", "2.1.0"))  # PEP 503
        self.assertIn("[an entry of your own advisories file]", added.summary)

    def test_what_is_not_exactly_the_shape_is_not_used_at_all(self):
        broken = {
            "not json": "{nope",
            "repeated keys": '{"format_version": 1, "updated": "2026-12-23", "updated": "2026-12-24"}',
            "a list": "[]",
            "another version": document() | {"format_version": 2},
            "true for the version": document() | {"format_version": True},
            "no date": {"format_version": 1},
            "a date in another form": document() | {"updated": "23.12.2026"},
            "an unknown key": document(extra=[]),
            "malicious is no list": document(malicious={}),
            "an entry that is no object": document(malicious=["shady-mcp"]),
            "an unknown registry": document(malicious=[ENTRY | {"ecosystem": "cargo"}]),
            "no name": document(malicious=[{key: value for key, value in ENTRY.items() if key != "name"}]),
            "a name with a blank": document(malicious=[ENTRY | {"name": "shady mcp"}]),
            "a version that is none": document(malicious=[ENTRY | {"first_bad": "one two"}]),
            "no fixed version": document(vulnerable=[{key: value for key, value in FIXED.items() if key != "fixed"}]),
            "a source over plain http": document(malicious=[ENTRY | {"source": "http://example.com/a"}]),
            "an empty summary": document(malicious=[ENTRY | {"summary": " "}]),
            "a key of the other list": document(malicious=[ENTRY | {"fixed": "2.0.0"}]),
            "too many entries": document(malicious=[ENTRY] * (advisory_file.MAX_ENTRIES + 1)),
        }
        for name, content in broken.items():
            with self.subTest(case=name):
                # one good entry beside the mistake: nothing of the file may be applied
                if isinstance(content, dict) and "vulnerable" not in content:
                    content = content | {"vulnerable": [FIXED]}
                self.put(content)
                loaded = advisory_file.load()
                self.assertTrue(loaded.present)
                self.assertTrue(loaded.problem, name)
                self.assertEqual(loaded.entries, 0)
                self.assertEqual(advisory_file.vulnerable(), advisories.VULNERABLE)

    def test_a_file_that_is_too_large_or_not_text_is_not_used(self):
        self.put(json.dumps(document()) + " " * advisory_file.MAX_FILE_BYTES)
        self.assertIn("larger than", advisory_file.load().problem)
        self.file.write_bytes(b"\xff\xfe{}")
        advisory_file._CACHE.clear()
        self.assertIn("not UTF-8", advisory_file.load().problem)

    def test_its_texts_are_cut_and_made_printable(self):
        self.put(document(malicious=[ENTRY | {"summary": "x\x1b[2J" + "y" * 5_000, "ids": "a\u202eb"}]))
        (entry,) = advisory_file.load().malicious
        self.assertNotIn("\x1b", entry.summary)
        self.assertNotIn("\u202e", entry.ids)
        self.assertLess(len(entry.summary), advisory_file.MAX_SUMMARY_CHARS + 100)  # the cut's own note, and the mark

    def test_a_changed_file_is_read_again(self):
        self.put(document(malicious=[ENTRY]))
        self.assertEqual(advisory_file.load().entries, 1)
        self.put(document(malicious=[ENTRY, ENTRY | {"name": "other-mcp"}]))
        self.assertEqual(advisory_file.load().entries, 2)
        self.file.unlink()
        self.assertFalse(advisory_file.load().present)

    def test_without_a_folder_of_its_own_no_file_is_read(self):
        with mock.patch.dict(os.environ, {home.ENV_VAR: "relative/path"}):
            self.assertIsNone(advisory_file.default_path())
            self.assertEqual(advisory_file.load(), advisory_file.Loaded(None))


class TheLaunchChecksCountIt(OwnFileTest):
    def test_an_entry_of_malware_fails_and_one_of_a_fix_warns(self):
        self.assertEqual(levels("npx", "-y", "shady-mcp@1.4.2"), [])
        self.put(document(malicious=[ENTRY], vulnerable=[FIXED, FIXED | {"fixed": "3.0.4", "introduced": "3.0.0"}]))
        self.assertEqual(levels("npx", "-y", "shady-mcp@1.4.2"), ["fail"])
        self.assertEqual(levels("npx", "shady-mcp"), ["fail"])  # unpinned: it may fetch one
        self.assertEqual(levels("npx", "shady-mcp@1.4.0"), ["warn"])
        self.assertEqual(levels("uvx", "files-mcp==2.0.0"), ["warn"])
        self.assertEqual(levels("uvx", "files-mcp==2.5.0"), [])
        self.assertEqual(levels("uvx", "files_mcp==3.0.2"), ["warn"])
        text = advisory_findings(runner_package(["npx", "shady-mcp@1.4.2"]))[0][1]
        self.assertIn("MAL-2026-99999", text)
        self.assertIn("your own advisories file", text)

    def test_it_can_only_add(self):
        built_in = advisories.MALICIOUS[0]
        # An entry of the file that names a built-in package with a later first version removes nothing.
        self.put(document(malicious=[ENTRY | {"name": built_in.name, "first_bad": "999.0.0"}]))
        pinned = f"{built_in.name}@{built_in.first_bad}"
        self.assertEqual(levels("npx", pinned)[0], "fail")

    def test_a_file_that_is_not_used_changes_no_verdict(self):
        self.put(document(malicious=[ENTRY], extra=1))
        self.assertEqual(levels("npx", "shady-mcp@1.4.2"), [])


class DoctorSaysWhatItCounts(OwnFileTest):
    def test_the_line_names_the_file_s_entries_and_date(self):
        plain = cli_doctor.advisories_line()
        self.assertEqual(plain.level, "info")
        self.assertNotIn("Your own file", plain.text)
        self.put(document(malicious=[ENTRY]))
        line = cli_doctor.advisories_line()
        self.assertEqual(line.level, "info")
        self.assertTrue(line.text.startswith(plain.text))
        self.assertIn("Your own file adds 1 entry, dated 2026-12-23", line.text)
        self.assertEqual(cli_doctor._own_advisories()["own_file"]["entries"], 1)

    def test_a_file_that_is_not_used_is_a_warning_that_says_so(self):
        self.put("{nope")
        line = cli_doctor.advisories_line()
        self.assertEqual(line.level, "warn")
        self.assertIn("is NOT used", line.text)
        self.assertIn("agent-sentinel advisories check", line.text)
        self.assertTrue(cli_doctor._own_advisories()["own_file"]["problem"])

    def test_without_a_file_the_report_has_no_such_key(self):
        self.assertEqual(cli_doctor._own_advisories(), {})


class FromOsvRecords(unittest.TestCase):
    def test_malware_counts_from_the_lowest_version_named_and_a_fix_makes_an_entry_a_range(self):
        made, notes = advisory_file.from_osv(OSV, "2026-12-23")
        self.assertEqual(made["malicious"], [{
            "ecosystem": "npm", "name": "shady-mcp", "first_bad": "1.4.1", "ids": "MAL-2026-99999",
            "summary": "Malicious code in shady-mcp (npm)", "source": "https://example.com/adv/1"}])
        self.assertEqual([(entry["name"], entry["fixed"], entry.get("introduced")) for entry in made["vulnerable"]],
                         [("Files_MCP", "2.1.0", None), ("Files_MCP", "3.0.4", "3.0.0")])
        self.assertEqual(made["vulnerable"][0]["ids"], "GHSA-aaaa-bbbb-cccc, CVE-2026-0001")
        self.assertEqual(made["vulnerable"][0]["source"], "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc")
        said = "\n".join(notes)
        self.assertIn("a range of GIT for Files_MCP was left out", said)
        self.assertIn("a package of Go, which is neither npm nor PyPI, was left out", said)
        self.assertIn("GHSA-dddd-eeee-ffff: the versions of unfixed-mcp from 1.0.0 on have no fixed version", said)

    def test_what_it_makes_is_a_file_the_reader_accepts(self):
        made, _ = advisory_file.from_osv(OSV, "2026-12-23")
        malicious, vulnerable, updated = advisory_file.parse(json.dumps(made))
        self.assertEqual((len(malicious), len(vulnerable), updated), (1, 2, "2026-12-23"))

    def test_malware_with_a_range_from_zero_or_no_versions_counts_every_version(self):
        for affected in ({"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}], "versions": ["2.0.0"]}, {}):
            record = {"id": "MAL-1", "affected": [{"package": {"ecosystem": "npm", "name": "x-mcp"}, **affected}]}
            made, _ = advisory_file.from_osv([record], "2026-12-23")
            self.assertEqual(made["malicious"][0]["first_bad"], advisory_file.EVERY_VERSION)

    def test_malware_is_told_by_an_alias_or_by_its_summary_too(self):
        package = [{"package": {"ecosystem": "PyPI", "name": "x-mcp"}, "versions": ["1.0"]}]
        for record in ({"id": "GHSA-x", "aliases": ["MAL-2026-1"], "affected": package},
                       {"id": "GHSA-y", "summary": "Malicious code in x-mcp (PyPI)", "affected": package}):
            made, _ = advisory_file.from_osv([record], "2026-12-23")
            self.assertEqual(len(made["malicious"]), 1, record["id"])

    def test_a_record_that_is_no_record_is_said_and_left_out(self):
        made, notes = advisory_file.from_osv(["text", {"summary": "no id"}, {"id": "X-1"}, {"id": "X-2", "affected": [
            {"package": {"ecosystem": "npm", "name": "bad name"}}]}], "2026-12-23")
        self.assertEqual((made["malicious"], made["vulnerable"]), ([], []))
        self.assertEqual(len(notes), 4)


class TheCommand(OwnFileTest):
    def test_check_says_what_both_lists_hold(self):
        code, out, _ = run_cli("advisories", "check")
        self.assertEqual(code, 0)
        self.assertIn(f"Built-in list: {len(advisories.MALICIOUS) + len(advisories.VULNERABLE)} entries, last "
                      f"updated {advisories.LAST_UPDATED}.", out)
        self.assertIn("Your own file: none at", out)
        self.put(document(malicious=[ENTRY], vulnerable=[FIXED | {"introduced": "1.0.0"}]))
        code, out, _ = run_cli("advisories", "check")
        self.assertEqual(code, 0)
        self.assertIn("dated 2026-12-23, adds 2 entries.", out)
        self.assertIn("  [malware]    npm shady-mcp: from 1.4.1 on (MAL-2026-99999)", out)
        self.assertIn("  [vulnerable] pypi files-mcp: from 1.0.0 fixed in 2.1.0 (CVE-2026-0001)", out)

    def test_check_exits_1_for_a_file_that_cannot_be_used(self):
        other = self.write("mine.json", document(malicious=[ENTRY | {"ecosystem": "cargo"}]))
        code, out, _ = run_cli("advisories", "check", other)
        self.assertEqual(code, 1)
        self.assertIn("cannot be used: \"malicious\" entry 1: \"ecosystem\" must be \"npm\" or \"pypi\"", out)
        self.assertIn("None of it is applied", out)

    def test_check_as_json(self):
        self.put(document(malicious=[ENTRY]))
        code, out, _ = run_cli("advisories", "check", "--format", "json")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(next(iter(data)), "format_version")
        self.assertEqual(data["built_in"]["last_updated"], advisories.LAST_UPDATED)
        self.assertEqual((data["file"]["present"], data["file"]["problem"], len(data["file"]["malicious"])),
                         (True, None, 1))

    def test_import_writes_a_new_file_and_says_what_it_left_out(self):
        records = self.write("osv.json", OSV)
        out_path = self.folder / "made.json"
        code, out, err = run_cli("advisories", "import", records, "--out", out_path, "--updated", "2026-12-20")
        self.assertEqual(code, 0)
        self.assertIn("Read 3 record(s): 1 entry of malware and 2 of vulnerable versions.", out)
        self.assertIn("left out: GHSA-dddd-eeee-ffff", out)
        self.assertIn("wrote", err)
        made = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual((made["format_version"], made["updated"], len(made["vulnerable"])), (1, "2026-12-20", 2))
        code, out, _ = run_cli("advisories", "check", out_path)
        self.assertEqual(code, 0)

    def test_import_takes_one_record_a_list_or_a_query_answer_and_never_overwrites(self):
        one = self.write("one.json", OSV[0])
        answer = self.write("answer.json", {"vulns": OSV[1:]})
        out_path = self.folder / "made.json"
        code, out, _ = run_cli("advisories", "import", one, answer, "--out", out_path)
        self.assertEqual(code, 0)
        self.assertIn("Read 3 record(s)", out)
        before = out_path.read_bytes()
        code, _, err = run_cli("advisories", "import", one, "--out", out_path)
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        self.assertEqual(out_path.read_bytes(), before)

    def test_import_refuses_what_is_no_json(self):
        bad = self.write("bad.json", "{nope")
        code, _, err = run_cli("advisories", "import", bad, "--out", self.folder / "made.json")
        self.assertEqual(code, 2)
        self.assertIn("is not JSON", err)
        self.assertFalse((self.folder / "made.json").exists())


if __name__ == "__main__":
    unittest.main()
