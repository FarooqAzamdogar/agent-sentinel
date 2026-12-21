"""What is published: the files of the source archive (the sdist), and the links of the page PyPI shows.

setuptools puts the package, README.md, LICENSE, pyproject.toml and MANIFEST.in
into the archive by itself. Everything else gets in through a rule of
MANIFEST.in: the helpers and fixtures of the tests, the examples, the documents,
the website and the workflows, all of which the tests read. A rule that is
misspelled, or that finds nothing, is only a warning in the output of a build,
and the archive then lacks files without anyone noticing: the archive of 0.6.0
held the 85 test modules and none of the helpers that 78 of them import.

So this module reads MANIFEST.in as setuptools does, and checks that

* every line is one this module can read;
* every file git tracks goes into the archive;
* every pattern that takes files in finds a tracked file;
* no rule takes in a file that .gitignore keeps out.

Nothing is built and setuptools is not needed. Where setuptools is installed,
one more test asks it which files the rules name and compares the answer with
this module's own.

The checks against git need git's list of tracked files. A copy of the
project without .git (an unpacked source archive) has none, and they are
skipped there: the release workflow compares the archive's list of files with
git's before it runs the tests from the unpacked archive.

PyPI shows README.md as the project's page and hosts none of the repository's
files, so the last class checks that the README links to a file by its full
address on GitHub, and that the file is there.
"""

import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "MANIFEST.in"

# The commands of MANIFEST.in: whether a folder comes before the patterns, and whether the command takes
# files in (True) or takes them out again (False).
COMMANDS = {
    "include": (False, True), "exclude": (False, False),
    "recursive-include": (True, True), "recursive-exclude": (True, False),
    "global-include": (False, True), "global-exclude": (False, False),
    "graft": (False, True), "prune": (False, False),
}
WILDCARDS = re.compile(r"[*?\[]")

# One line of .gitignore, and paths it keeps out of the repository in the folders the rules name. None of
# them may get into the archive: a build from a folder in use must give what a build from a clean one gives.
KEPT_OUT = {
    "__pycache__/": ("tests/__pycache__/support.cpython-313.pyc", "examples/__pycache__/demo.cpython-312.pyc",
                     "tests/attack_corpus/__pycache__/make_published.cpython-310.pyc",
                     "agent_sentinel/__pycache__/policy.cpython-313.pyc"),
    "*.pyc": ("tests/support.pyc", "examples/demo.pyc", "docs/site.pyc"),
    "build/": ("build/lib/agent_sentinel/policy.py", "build/bdist.linux-x86_64/wheel/agent_sentinel/policy.py"),
    "dist/": ("dist/agent_sentinel_mcp-0.7.0.tar.gz", "dist/agent_sentinel_mcp-0.7.0-py3-none-any.whl"),
    "*.egg-info/": ("agent_sentinel_mcp.egg-info/SOURCES.txt", "agent_sentinel.egg-info/SOURCES.txt"),
    "audit.jsonl": ("audit.jsonl", "tests/audit.jsonl", "examples/audit.jsonl", "docs/audit.jsonl"),
    "pins.json": ("pins.json", "tests/pins.json", "tests/claude_code_events/pins.json", "examples/pins.json"),
    # Notes of a working folder: a record of a session, and a library of prompt files for a coding agent.
    "CHAT_HISTORY.md": ("CHAT_HISTORY.md",),
    "codex-intelligence-library/": ("codex-intelligence-library/AGENTS.md", "codex-intelligence-library/README.md",
                                    "codex-intelligence-library/protocols/ORACLE.md"),
}

# What setuptools is asked in a process of its own, so that importing it changes nothing in this one: the
# files that the lines of MANIFEST.in name in the folder given, as JSON. Exit code 3: there is no setuptools.
ASK_SETUPTOOLS = r"""
import json, logging, os, sys
try:
    from setuptools.command.egg_info import FileList
except Exception:
    sys.exit(3)
logging.disable(logging.CRITICAL)  # a pattern that finds nothing is a warning, not news for this test
os.chdir(sys.argv[1])
files = FileList()
for line in json.loads(sys.stdin.read()):
    files.process_template_line(line)
print(json.dumps(sorted({name.replace(os.sep, "/") for name in files.files})))
"""


class Rule:
    """One pattern of one line of MANIFEST.in: which files it names, and whether it takes them in or out."""

    def __init__(self, command, folder, pattern):
        self.command = command
        self.takes_in = COMMANDS[command][1]
        self.folder = folder.split("/") if folder else []
        self.pattern = pattern.split("/") if pattern else []
        self.text = " ".join(word for word in (command, folder, pattern) if word)

    def names(self, path):
        """Whether the rule names the file at `path` (relative to the project folder, with "/" between parts).

        As setuptools reads the commands: "*" and "?" stay inside one part of
        a path. `include` and `exclude` name files by their whole path; the
        recursive commands name files at any depth of their folder, and the
        global ones at any depth of the project, by the end of the path;
        `graft` and `prune` name everything inside a folder. Capital and
        small letters differ, which is the strict reading: setuptools on
        Windows takes them for the same.
        """
        parts = path.split("/")
        if self.command in ("graft", "prune"):
            return len(parts) > len(self.folder) and parts[:len(self.folder)] == self.folder
        if self.command in ("include", "exclude"):
            return _alike(parts, self.pattern)
        if parts[:len(self.folder)] != self.folder or len(parts) < len(self.folder) + len(self.pattern):
            return False
        return _alike(parts[-len(self.pattern):], self.pattern)


def _alike(parts, patterns):
    return len(parts) == len(patterns) and all(fnmatch.fnmatchcase(part, pattern)
                                               for part, pattern in zip(parts, patterns))


def lines_of(text):
    """The lines of a MANIFEST.in that say something: no comments (from a "#" to the end of a line), no blanks."""
    lines = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return lines


def rules_of(text):
    """The rules of a MANIFEST.in, in order. ValueError for a line this module does not read as setuptools would.

    setuptools prints a warning for a line it cannot use and builds the
    archive without it, so a line is an error here when it has a command
    setuptools does not know or too few words. So is what this module does
    not model: a backslash (a line that goes on, or an escaped "#"), "**",
    and a wildcard in the folder of a command that takes one.
    """
    rules = []
    for line in lines_of(text):
        command, *words = line.split()
        if command not in COMMANDS:
            raise ValueError(f"{line!r}: {command!r} is not a command of MANIFEST.in")
        if "\\" in line or "**" in line:
            raise ValueError(f"{line!r}: a backslash or '**' is not read by tests/test_packaging.py; write the "
                             "line without it")
        takes_folder = COMMANDS[command][0]
        if command in ("graft", "prune"):
            if len(words) != 1:
                raise ValueError(f"{line!r}: {command} takes one folder")
            folders, patterns = words, [""]
        elif takes_folder:
            if len(words) < 2:
                raise ValueError(f"{line!r}: {command} takes a folder and at least one pattern")
            folders, patterns = words[:1], words[1:]
        else:
            if not words:
                raise ValueError(f"{line!r}: {command} takes at least one pattern")
            folders, patterns = [""], words
        if WILDCARDS.search(folders[0]):
            raise ValueError(f"{line!r}: a wildcard in the folder is not read by tests/test_packaging.py; name "
                             "the folder")
        rules += [Rule(command, folders[0].rstrip("/"), pattern) for pattern in patterns]
    return rules


def taken_in(rules, paths, already=()):
    """The files that end up in the archive: `already` and those of `paths` that a rule takes in, less those
    a later rule takes out again. The rules apply in order, as setuptools applies them."""
    chosen = set(already)
    for rule in rules:
        if rule.takes_in:
            chosen |= {path for path in paths if rule.names(path)}
        else:
            chosen = {path for path in chosen if not rule.names(path)}
    return chosen


def tracked_files():
    """The files git tracks, or None when this copy of the project is not the top of a git work tree."""
    if not (ROOT / ".git").exists():
        return None
    try:
        listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if listed.returncode != 0:
        return None
    return [name for name in listed.stdout.decode("utf-8", errors="surrogateescape").split("\0") if name]


def files_here():
    """Every file in this copy of the project, tracked or not, apart from git's own folder."""
    found = []
    for folder, folders, names in os.walk(ROOT):
        folders[:] = [name for name in folders if name != ".git" or Path(folder) != ROOT]
        found += [(Path(folder) / name).relative_to(ROOT).as_posix() for name in names]
    return found


def added_by_setuptools():
    """A function that says whether setuptools puts a file into the archive with no rule, from pyproject.toml.

    Those files are the build's own two, the readme, the license files, and
    the modules of the packages (a folder inside a package is not one of them).
    """
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    packages = re.search(r"^packages = \[(.*)\]$", text, re.MULTILINE)
    readme = re.search(r'^readme = "([^"]+)"$', text, re.MULTILINE)
    licenses = re.search(r"^license-files = \[(.*)\]$", text, re.MULTILINE)
    if not (packages and readme and licenses):
        raise AssertionError("pyproject.toml no longer names its packages, readme and license-files on one line each")
    named = {"pyproject.toml", "MANIFEST.in", readme.group(1), *re.findall(r'"([^"]+)"', licenses.group(1))}
    modules = [f"{package}/*.py" for package in re.findall(r'"([^"]+)"', packages.group(1))]

    def added(path):
        return path in named or any(_alike(path.split("/"), pattern.split("/")) for pattern in modules)

    return added


class ReadingTheManifest(unittest.TestCase):
    """The reader itself, on rules written here."""

    def names(self, text, paths):
        return sorted(taken_in(rules_of(text), paths))

    def test_a_pattern_stays_inside_one_folder(self):
        paths = ["notes.md", "docs/notes.md", "docs/deep/notes.md", "notes.mdx", ".notes.md"]
        self.assertEqual(self.names("include *.md", paths), [".notes.md", "notes.md"])
        self.assertEqual(self.names("include docs/*.md", paths), ["docs/notes.md"])
        self.assertEqual(self.names("include docs/*/n?tes.md", paths), ["docs/deep/notes.md"])

    def test_a_recursive_rule_reaches_every_depth_of_its_folder_and_no_other_folder(self):
        paths = ["tests/a.py", "tests/deep/er/b.py", "tests/c.json", "tests2/d.py", "tests.py", "x/tests/e.py"]
        self.assertEqual(self.names("recursive-include tests *.py", paths), ["tests/a.py", "tests/deep/er/b.py"])
        self.assertEqual(self.names("recursive-include tests *.py *.json", paths),
                         ["tests/a.py", "tests/c.json", "tests/deep/er/b.py"])
        self.assertEqual(self.names("graft tests", paths), ["tests/a.py", "tests/c.json", "tests/deep/er/b.py"])
        self.assertEqual(self.names("global-include *.py", paths),
                         ["tests.py", "tests/a.py", "tests/deep/er/b.py", "tests2/d.py", "x/tests/e.py"])

    def test_the_rules_apply_in_order(self):
        paths = ["tests/a.py", "tests/a.pyc", "tests/pins.json", "tests/deep/pins.json", "tests/b.json"]
        self.assertEqual(self.names("graft tests\nglobal-exclude *.py[cod] pins.json", paths),
                         ["tests/a.py", "tests/b.json"])
        self.assertEqual(self.names("global-exclude pins.json\ngraft tests", paths), sorted(paths))
        self.assertEqual(self.names("graft tests\nprune tests/deep\nexclude tests/a.pyc", paths),
                         ["tests/a.py", "tests/b.json", "tests/pins.json"])
        self.assertEqual(self.names("graft tests\nrecursive-exclude tests *.json", paths),
                         ["tests/a.py", "tests/a.pyc"])

    def test_a_rule_takes_out_what_setuptools_added_too(self):
        rules = rules_of("global-exclude *.md")
        self.assertEqual(taken_in(rules, ["README.md", "x.py"], already=["README.md", "x.py"]), {"x.py"})

    def test_capital_and_small_letters_differ(self):
        self.assertEqual(self.names("include *.md", ["README.MD", "notes.md"]), ["notes.md"])

    def test_comments_and_blank_lines_say_nothing(self):
        text = "# a comment\n\n   \ninclude a.md   # and one after a rule\n  # indented\ninclude b.md\n"
        self.assertEqual(lines_of(text), ["include a.md", "include b.md"])
        self.assertEqual([rule.text for rule in rules_of(text)], ["include a.md", "include b.md"])

    def test_a_line_setuptools_would_only_warn_about_is_an_error(self):
        for line, expected in (("inclde *.md", "is not a command"), ("recursive-include tests", "a folder and"),
                               ("include", "at least one pattern"), ("graft", "takes one folder"),
                               ("graft a b", "takes one folder"), ("prune", "takes one folder"),
                               ("include a.md \\", "a backslash or '**'"), ("include docs/**/*.md", "a backslash"),
                               ("recursive-include test* *.py", "a wildcard in the folder")):
            with self.subTest(line=line), self.assertRaises(ValueError) as caught:
                rules_of(line)
            self.assertIn(expected, str(caught.exception))


class TheSourceArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = MANIFEST.read_text(encoding="utf-8")

    def tracked(self):
        files = tracked_files()
        if files is None:
            self.skipTest("this copy of the project is not a git work tree, so there is no list of tracked files")
        return files

    def test_every_line_of_the_manifest_can_be_read(self):
        rules = rules_of(self.text)
        self.assertTrue([rule for rule in rules if rule.takes_in])
        self.assertTrue(self.text.isascii(), "MANIFEST.in is read with the encoding of the machine that builds")

    def test_every_file_git_tracks_goes_into_the_archive(self):
        tracked = self.tracked()
        self.assertIn("tests/support.py", tracked)  # the list is this project's
        added = added_by_setuptools()
        archive = taken_in(rules_of(self.text), tracked, already=[path for path in tracked if added(path)])
        self.assertEqual(sorted(set(tracked) - archive), [],
                         "tracked, but in no rule of MANIFEST.in: the source archive would lack these files")

    def test_the_files_the_tests_read_get_in_by_a_rule(self):
        # Not by what setuptools adds itself: it takes tests/test*.py and leaves the helpers they import.
        tracked = self.tracked()
        named = taken_in(rules_of(self.text), tracked)
        needed = [path for path in tracked
                  if path.startswith(("tests/", "examples/", "benchmarks/", "docs/", ".github/"))]
        needed += ["ARCHITECTURE.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "policy.example.json"]
        self.assertGreater(len(needed), 200)
        self.assertEqual(sorted(set(needed) - named), [])

    def test_every_pattern_that_takes_files_in_finds_a_tracked_file(self):
        tracked = self.tracked()
        for rule in rules_of(self.text):
            if rule.takes_in:
                with self.subTest(rule=rule.text):
                    self.assertTrue(any(rule.names(path) for path in tracked), "the rule finds no tracked file")

    def test_no_rule_takes_in_what_gitignore_keeps_out(self):
        rules = rules_of(self.text)
        for line, paths in KEPT_OUT.items():
            with self.subTest(gitignore=line):
                self.assertEqual(sorted(taken_in(rules, list(paths))), [])
        ignore_file = ROOT / ".gitignore"
        if ignore_file.is_file():
            self.assertEqual(lines_of(ignore_file.read_text(encoding="utf-8")), list(KEPT_OUT),
                             "a line of .gitignore that KEPT_OUT in this module does not know: give it paths there")

    def test_setuptools_names_the_same_files_where_it_is_installed(self):
        # Every file in this folder, tracked or not: both readings look at the same folder, with or without git.
        asked = subprocess.run([sys.executable, "-c", ASK_SETUPTOOLS, str(ROOT)], capture_output=True, timeout=120,
                               input=json.dumps(lines_of(self.text)).encode("utf-8"))
        if asked.returncode == 3:
            self.skipTest("setuptools is not installed for this Python")
        if asked.returncode != 0:  # a setuptools whose FileList this test does not know how to ask
            self.skipTest("setuptools could not be asked: "
                          + asked.stderr.decode("utf-8", errors="replace").strip()[-300:])
        answer = [line for line in asked.stdout.decode("utf-8").splitlines() if line.strip()][-1]
        self.assertEqual(sorted(taken_in(rules_of(self.text), files_here())), json.loads(answer))


# The files besides the modules that the package itself must hold: what an installed copy reads (the schema
# `agent-sentinel schema policy` prints) or what tells a type checker that the package has types (py.typed, PEP 561).
PACKAGE_DATA = ("py.typed", "policy.schema.json")

# Asked in a process of its own, in a copy of the project's build files: build the wheel with setuptools as it is
# installed (no download: the build backend is called directly), and print the names in it. Exit code 3: there is
# no setuptools, or it cannot build a wheel without something more.
BUILD_WHEEL = r"""
import json, logging, os, sys, zipfile
try:
    import setuptools
    from setuptools import build_meta
except Exception:
    sys.exit(3)
source, out, least = sys.argv[1], sys.argv[2], int(sys.argv[3])  # read first: the build sets sys.argv for setup()
try:
    if int(setuptools.__version__.split(".")[0]) < least:
        sys.exit(3)  # older than pyproject.toml asks for, so it cannot read the [project] table
except ValueError:
    sys.exit(3)
logging.disable(logging.CRITICAL)
os.chdir(source)
try:
    name = build_meta.build_wheel(out)
except ImportError:  # an older setuptools that needs the wheel package
    sys.exit(3)
with zipfile.ZipFile(os.path.join(out, name)) as wheel:
    print(json.dumps(sorted(wheel.namelist())))
"""


class ThePackageData(unittest.TestCase):
    """py.typed and the policy's JSON Schema are in the package: in pyproject.toml's package-data, in the source
    archive by a rule of MANIFEST.in, and in a wheel built from them."""

    def test_pyproject_names_each_file_and_each_is_there(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        found = re.search(r'^\[tool\.setuptools\.package-data\]\nagent_sentinel = \[(.*)\]$', text, re.MULTILINE)
        self.assertIsNotNone(found, "pyproject.toml has no package-data for agent_sentinel on one line")
        self.assertEqual(sorted(re.findall(r'"([^"]+)"', found.group(1))), sorted(PACKAGE_DATA))
        for name in PACKAGE_DATA:
            with self.subTest(file=name):
                self.assertTrue((ROOT / "agent_sentinel" / name).is_file())

    def test_py_typed_is_empty_and_the_schema_is_json(self):
        self.assertEqual((ROOT / "agent_sentinel" / "py.typed").read_bytes(), b"")
        json.loads((ROOT / "agent_sentinel" / "policy.schema.json").read_text(encoding="utf-8"))

    def test_a_rule_of_the_manifest_takes_each_file_into_the_source_archive(self):
        rules = rules_of(MANIFEST.read_text(encoding="utf-8"))
        paths = [f"agent_sentinel/{name}" for name in PACKAGE_DATA]
        self.assertEqual(sorted(taken_in(rules, paths)), sorted(paths))

    def test_a_wheel_built_from_the_project_holds_each_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, out = Path(tmp) / "source", Path(tmp) / "dist"
            out.mkdir()
            for name in ("pyproject.toml", "MANIFEST.in", "README.md", "LICENSE"):
                (source / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, source / name)
            shutil.copytree(ROOT / "agent_sentinel", source / "agent_sentinel",
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            least = re.search(r'^requires = \["setuptools>=(\d+)"\]$', (ROOT / "pyproject.toml").read_text(
                encoding="utf-8"), re.MULTILINE)
            self.assertIsNotNone(least, "pyproject.toml asks for no least version of setuptools on one line")
            built = subprocess.run([sys.executable, "-c", BUILD_WHEEL, str(source), str(out), least.group(1)],
                                   capture_output=True, timeout=300)
        if built.returncode == 3:
            self.skipTest("setuptools as new as pyproject.toml asks for, building a wheel by itself, is not "
                          "installed for this Python")
        self.assertEqual(built.returncode, 0, built.stderr.decode("utf-8", errors="replace")[-2000:])
        names = json.loads([line for line in built.stdout.decode("utf-8").splitlines() if line.strip()][-1])
        for name in PACKAGE_DATA:
            with self.subTest(file=name):
                self.assertIn(f"agent_sentinel/{name}", names)
        self.assertIn("agent_sentinel/cli_schema.py", names)


class TheProjectPage(unittest.TestCase):
    """README.md is the project's page on PyPI, which shows the text and hosts no file of the repository.

    A link such as [SECURITY.md](SECURITY.md) works on GitHub and leads
    nowhere there. So a link to a file is a full address of that file on
    GitHub, on the main branch, as the links of pyproject.toml are.
    """

    @classmethod
    def setUpClass(cls):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        prose = re.sub(r"(?ms)^ *```.*?^ *```$", "", text)  # code blocks hold patterns that look like links
        prose = re.sub(r"`[^`\n]*`", "", prose)
        cls.links = re.findall(r"\]\(([^()\s]+)\)", prose)
        source = re.search(r'^Source = "([^"]+)"$', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.MULTILINE)
        cls.files = source.group(1) + "/blob/main/"

    def test_every_link_is_within_the_page_or_a_full_https_address(self):
        self.assertGreater(len(self.links), 20)  # the search works
        self.assertIn(self.files + "GUIDE.md", self.links)
        self.assertEqual([link for link in self.links if not link.startswith(("#", "https://"))], [])

    def test_every_link_to_a_file_of_the_repository_names_a_file_that_is_there(self):
        to_files = [link for link in self.links if link.startswith(self.files)]
        self.assertIn(self.files + "SECURITY.md", to_files)
        for link in to_files:
            with self.subTest(link=link):
                path = link[len(self.files):].split("#", 1)[0]  # the guide's sections: TheShortReadme
                self.assertNotIn("..", path.split("/"))
                self.assertTrue((ROOT / path).is_file(), "no such file in the project")


def heading_anchors(markdown):
    """The anchors GitHub gives the headings of a Markdown file: lower case, spaces as "-", other punctuation gone."""
    text = re.sub(r"(?ms)^ *```.*?^ *```$", "", markdown)
    anchors, seen = set(), {}
    for heading in re.findall(r"^#{1,6} +(.+?) *$", text, re.MULTILINE):
        slug = re.sub(r"[^\w\- ]", "", heading.replace("`", "").strip().lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(slug if count == 0 else f"{slug}-{count}")
    return anchors


class TheShortReadme(unittest.TestCase):
    """Since 0.66 the README is the short page (what it is, install, a quick start) and GUIDE.md the full one."""

    @classmethod
    def setUpClass(cls):
        cls.readme = (ROOT / "README.md").read_text(encoding="utf-8")
        cls.guide = (ROOT / "GUIDE.md").read_text(encoding="utf-8")

    def test_it_stays_short(self):
        self.assertLess(len(self.readme.split()), 1200)
        self.assertGreater(len(self.guide.split()), 20 * len(self.readme.split()))

    def test_every_link_into_the_guide_names_one_of_its_headings(self):
        anchors = heading_anchors(self.guide)
        self.assertIn("what-the-proxy-does-with-each-mcp-message", anchors)  # the reading works
        self.assertIn("cursor-experimental", anchors)
        linked = re.findall(r"/blob/main/GUIDE\.md#([^()\s]+)\)", self.readme)
        self.assertGreater(len(linked), 10)
        for anchor in linked:
            with self.subTest(anchor=anchor):
                self.assertIn(anchor, anchors)

    def test_every_link_into_the_guide_from_the_other_documents_names_one_of_its_headings(self):
        anchors = heading_anchors(self.guide)
        for name in ("ARCHITECTURE.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md"):
            for anchor in re.findall(r"GUIDE\.md#([^()\s]+)\)", (ROOT / name).read_text(encoding="utf-8")):
                with self.subTest(file=name, anchor=anchor):
                    self.assertIn(anchor, anchors)

    def test_each_command_it_shows_is_one_the_guide_shows(self):
        blocks = re.findall(r"(?ms)^```bash\n(.*?)^```$", self.readme)
        lines = [line for block in blocks for line in block.splitlines() if line.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            with self.subTest(line=line):
                self.assertIn(line, self.guide)

    def test_the_guide_says_where_the_short_page_is(self):
        self.assertIn("The [README](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/README.md) is the short "
                      "version", self.guide)


if __name__ == "__main__":
    unittest.main()
