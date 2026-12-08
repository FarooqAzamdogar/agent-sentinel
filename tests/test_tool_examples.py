"""Every tool agent-sentinel ships has a real-world example that gives its result, and the website shows them.

tests/tool_examples.py runs each example (every command and sub-command of `agent-sentinel --help`, the hook
of every host, the library, the GitHub Action and the pre-commit hook) in a temporary folder with its own
home folder, and writes the website's #tools section from what the runs printed. Here every example is run
again: each must give its result, every tool must have one, and the page must hold what the runs print now.
The outputs name paths and permissions as the machine that recorded them does, so the page is compared in
full only on the platform it was recorded on (its data-recorded-on); everywhere, each tool must be on it,
with its command in sight and its output one click away, and the page's filter may hide none of them
until the page's script runs.
"""

import argparse
import html
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

import tool_examples
from tool_examples import EXAMPLES, Lab

from agent_sentinel import __main__ as cli
from agent_sentinel import hosts

# The hosts whose adapters the README calls experimental: their cards must say so.
EXPERIMENTAL_HOSTS = {"cursor", "gemini", "qwen"}
# The tools that are not commands: the library's three ways in, and the two ways CI runs it.
OTHER_TOOLS = {"Firewall.run()", "guard()", "claude_sdk_hooks()", "GitHub Action", "pre-commit hook"}
# All the examples take about 20 seconds; a run far slower than that is a fault of its own.
MAX_SECONDS_FOR_ALL = 300


def _sub_commands(parser: argparse.ArgumentParser) -> list[str]:
    """The sub-commands of a command (hook install, pins list, ...): none for most."""
    for action in parser._actions:  # noqa: SLF001  (argparse keeps them only here)
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            return list(action.choices)
    return []


class EveryToolHasAnExample(unittest.TestCase):
    """Which examples there are: no run needed."""

    tools = {example.tool for example in EXAMPLES}

    def test_every_command_of_help_has_an_example(self):
        _, parsers = cli._build_parser()
        commands = {example.tool.split()[0] for example in EXAMPLES if example.group == "commands"}
        for name in ("proxy", *cli._COMMAND_NAMES):
            with self.subTest(command=name):
                self.assertIn(name, commands)
        for name, parser in parsers.items():
            for sub in _sub_commands(parser):
                with self.subTest(command=f"{name} {sub}"):
                    self.assertIn(f"{name} {sub}", self.tools)

    def test_every_host_has_a_hook_example_and_the_new_ones_say_experimental(self):
        for name in hosts.HOSTS:
            with self.subTest(host=name):
                found = [example for example in EXAMPLES if example.tool == f"hook {name}"]
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0].group, "hooks")
                self.assertEqual(found[0].experimental, name in EXPERIMENTAL_HOSTS)
        self.assertLessEqual(EXPERIMENTAL_HOSTS, set(hosts.HOSTS))

    def test_the_library_the_action_and_pre_commit_have_examples(self):
        self.assertLessEqual(OTHER_TOOLS, self.tools)

    def test_every_example_is_in_a_group_and_has_a_known_result(self):
        groups = {key for key, _, _ in tool_examples.GROUPS}
        for example in EXAMPLES:
            with self.subTest(tool=example.tool):
                self.assertIn(example.group, groups)
                self.assertIn(example.result, tool_examples.RESULT_COLORS)
                self.assertTrue(example.does and example.case)


class TheLab(unittest.TestCase):
    """The examples' temporary folder: nothing of the person running them gets in, nothing varying gets out."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="agent-sentinel-lab-test-")
        self.addCleanup(folder.cleanup)
        self.lab = Lab(Path(folder.name))

    def test_the_environment_is_built_from_nothing_and_points_into_the_lab(self):
        environment = self.lab.environment()
        allowed = set(tool_examples.KEPT_VARIABLES) | {
            "PATH", "PYTHONPATH", "PYTHONUTF8", "PYTHONIOENCODING", "COLUMNS", "HOME", "USERPROFILE", "APPDATA",
            "LOCALAPPDATA", "XDG_CONFIG_HOME", "AGENT_SENTINEL_HOME", "TEMP", "TMP", "TMPDIR"}
        self.assertLessEqual(set(environment), allowed)
        for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "TEMP", "TMP", "TMPDIR"):
            with self.subTest(variable=name):
                self.assertTrue(Path(environment[name]).is_relative_to(self.lab.root))
        self.assertEqual(Path(environment["AGENT_SENTINEL_HOME"]), self.lab.home / ".agent-sentinel")
        self.assertEqual(environment["PATH"], os.path.dirname(sys.executable))

    def test_masked_hides_the_folder_the_python_and_what_varies(self):
        inside = self.lab.work / "policy.json"
        text = (f"Wrote {inside}\n{sys.executable} -m agent_sentinel\nBlocked (ref 0a1b2c3d)\n"
                f"at 2026-12-08T10:11:12Z, session 0123456789abcdef\n{'ab' * 32}\n"
                f"agent-sentinel {tool_examples.__version__}\n")
        masked = self.lab.masked(text)
        self.assertEqual(masked, "Wrote <tmp>/work/policy.json\npython -m agent_sentinel\nBlocked (ref xxxxxxxx)\n"
                                 "at <time>, session <random id>\n<sha256>\nagent-sentinel <version>\n")

    def test_masked_keeps_the_quotes_of_json(self):
        text = '{"command": ' + json.dumps(sys.executable) + "}"
        self.assertEqual(self.lab.masked(text), '{"command": "python"}')


class EveryExampleGivesItsResult(unittest.TestCase):
    """Run every example once, then check what each gave and what the page shows."""

    @classmethod
    def setUpClass(cls):
        started = time.monotonic()
        cls.outcomes = tool_examples.run_all()
        cls.seconds = time.monotonic() - started
        cls.page = tool_examples.SITE.read_text(encoding="utf-8")
        cls.section = tool_examples.section_on_site()

    def test_each_example_gives_its_result(self):
        self.assertEqual(len(self.outcomes), len(EXAMPLES))
        for result in self.outcomes:
            with self.subTest(tool=result.example.tool, case=result.example.case):
                self.assertEqual(result.problems, [])
                self.assertTrue(result.shown_output, "the page would show no output")

    def test_the_runs_take_a_bounded_time(self):
        self.assertLess(self.seconds, MAX_SECONDS_FOR_ALL)

    def test_no_output_shows_the_lab_the_python_or_the_made_up_token(self):
        for result in self.outcomes:
            shown = "\n".join([result.command, *result.shown_output, *result.shown_input])
            with self.subTest(tool=result.example.tool):
                self.assertNotIn(tool_examples.fake_token(), shown)
                self.assertNotIn(sys.executable, shown)
                # The lab's own folder, not the temporary folder it is in: on Linux that is /tmp, and the
                # events of the examples have paths such as /home/dev/.qwen/tmp/chats.
                self.assertNotIn(tool_examples.LAB_PREFIX, shown)

    def test_the_page_holds_what_the_runs_print(self):
        recorded = re.search(r'data-recorded-on="([^"]+)"', self.section)
        self.assertIsNotNone(recorded, "the section does not say where it was recorded")
        if recorded.group(1) != sys.platform:
            self.skipTest(f"the page was recorded on {recorded.group(1)}, whose paths and permissions it shows")
        self.assertEqual(self.section, tool_examples.render_section(self.outcomes),
                         "docs/index.html is not what the examples print: run python tests/tool_examples.py "
                         "--write-site")

    def test_every_tool_and_its_result_is_on_the_page(self):
        cards = re.split(r'<li class="tool" id="([^"]+)">', self.section)[1:]
        ids, cards = cards[0::2], cards[1::2]
        self.assertEqual(len(cards), len(EXAMPLES))
        self.assertEqual(ids, tool_examples.card_ids(list(EXAMPLES)))
        for example, card in zip(EXAMPLES, cards):
            with self.subTest(tool=example.tool):
                self.assertIn(f"<code>{html.escape(example.tool)}</code>", card)
                self.assertIn(f"{html.escape(example.result)}</span>", card)
                self.assertIn(f"exit code {example.exit_code}</span>", card)
                self.assertEqual("experimental</span>" in card, example.experimental)
                self.assertIn(f'<p class="tool__does">{html.escape(example.does)}</p>', card)
                # The command is in sight; the case, the input and the real output open on request.
                shown, opened, hidden = card.partition('<details class="tool__more">')
                self.assertTrue(opened, "the card has no closed <details> for its output")
                self.assertEqual(shown.count('<div class="code tool__cmd">'), 1)
                self.assertIn("<summary>", hidden)
                self.assertIn("Show the real output</span>", hidden)
                self.assertIn(html.escape(example.case), hidden)
                self.assertEqual(hidden.count('<div class="code tool__out">'), 1)
                self.assertEqual(hidden.count('<div class="code tool__in">'), 1 if example.shown_input else 0)
                if example.note:
                    self.assertIn(html.escape(example.note), hidden)

    def test_every_card_has_an_id_of_its_own_that_no_other_part_of_the_page_uses(self):
        ids = tool_examples.card_ids(list(EXAMPLES))
        self.assertEqual(len(set(ids)), len(ids))
        for card_id in ids:
            with self.subTest(card=card_id):
                self.assertRegex(card_id, r"^tool-[a-z0-9]+(-[a-z0-9]+)*$")
                self.assertEqual(self.page.count(f'id="{card_id}"'), 1)
        # A link elsewhere on the page that names a card names one that is there.
        named = set(re.findall(r'href="#(tool-[^"]+)"', self.page))
        self.assertLessEqual(named, set(ids))

    def test_the_filter_hides_no_tool_until_the_script_runs(self):
        # Every card is in the page as written, none of them hidden, and each output is a closed <details>,
        # which opens without a script. The buttons and the search box are shown only once the script runs.
        self.assertEqual(re.findall(r"<(?:li|div|ul|details|h3|h4)\b[^>]*\shidden\b[^>]*>", self.section), [])
        self.assertNotIn("<details open", self.section)
        self.assertNotIn(" open>", self.section)
        self.assertEqual(self.section.count('<details class="tool__more">'), len(EXAMPLES))
        self.assertEqual(re.findall(r"<[a-z0-9]+\b[^>]*\shidden\b[^>]*>", self.section),
                         ['<p class="tools__none" data-tools-none hidden>'])
        styles = (tool_examples.SITE.parent / "styles.css").read_text(encoding="utf-8")
        self.assertRegex(styles, r"html:not\(\.js\)\s+\.tools__controls\s*\{\s*display:\s*none;\s*\}")
        hiding = re.findall(r"([^{}]*)\{[^{}]*(?:display:\s*none|visibility:\s*hidden)[^{}]*\}", styles)
        self.assertEqual([selector.strip() for selector in hiding
                          if re.search(r"\.(?:tool|tools__group|tools__list)(?![\w-])", selector)], [])

    def test_the_filter_has_a_button_for_every_group_that_counts_its_tools(self):
        chips = re.findall(r'<button type="button" class="chip-btn" data-tools-group="([^"]+)" '
                           r'aria-pressed="(true|false)">([^<]+) <span class="chip-btn__n">(\d+)</span></button>',
                           self.section)
        groups = [key for key, _, _ in tool_examples.GROUPS]
        self.assertEqual([key for key, _, _, _ in chips], ["all", *groups])
        self.assertEqual([pressed for _, pressed, _, _ in chips], ["true"] + ["false"] * len(groups))
        counts = {key: int(count) for key, _, _, count in chips}
        self.assertEqual(counts["all"], len(EXAMPLES))
        for key in groups:
            with self.subTest(group=key):
                self.assertEqual(counts[key], sum(1 for example in EXAMPLES if example.group == key))
                self.assertEqual(self.section.count(f'id="tools-{key}" data-tools-section="{key}"'), 1)
        self.assertEqual(self.section.count('<input type="search" data-tools-find placeholder="Find a tool"'), 1)
        self.assertIn('<span class="visually-hidden">Find a tool</span>', self.section)
        self.assertIn('role="status" aria-live="polite" data-tools-count>', self.section)
        self.assertIn('<button type="button" class="link-btn" data-tools-reset>', self.section)

    def test_the_section_is_on_the_page_and_in_its_navigation(self):
        self.assertIn('<section class="section" id="tools"', self.page)
        self.assertIn('<a href="#tools">Tools</a>', self.page)
        self.assertEqual(self.page.count(tool_examples.BEGIN_MARK), 1)
        self.assertEqual(self.page.count(tool_examples.END_MARK), 1)


if __name__ == "__main__":
    unittest.main()
