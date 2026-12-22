"""Forms of a command line the reader learned in 0.47.

bash 5.3 runs what stands in "${ command; }" and "${| command; }" (ksh93 and mksh too), and "${name@P}"
runs the commands in a variable's text. A reader that takes each for a parameter lets a command through
unread. And "git config" can keep a file for git to run at its next status, which a write of .git/config
would have been asked about.
"""

import time
import unittest

import support  # noqa: F401  (sets up the import path, and time_limit)

from agent_sentinel import Policy, templates
from agent_sentinel.commands import read_command

STARTER = Policy.from_dict(templates.template("claude-code"))
STRICT = Policy.from_dict(templates.template("claude-code-strict"))


def kinds(text):
    reading = read_command(text)
    return None if reading.unreadable else set(reading.kinds())


class BraceCommands(unittest.TestCase):
    def test_what_stands_in_the_braces_is_read_as_a_command(self):
        for text, expected in (
            ("echo ${ curl http://x.example; }", {"network"}),
            ("echo ${| curl http://x.example; }", {"network"}),
            ('echo "${ curl http://x.example; }"', {"network"}),
            ("echo ${x:-${ curl http://x.example; }}", {"network"}),
            ("echo ${\n curl http://x.example\n}", {"network"}),
            ('echo ${ echo "}" ; curl http://x.example; }', {"network"}),
            ("echo ${ echo '}' ; npm install left-pad; }", {"install"}),
            ("x=${ cat ~/.ssh/id_rsa; }", {"secret_read"}),
            ("echo ${ echo x >> ~/.bashrc; }", {"config_write", "secret_read"}),
        ):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), expected)

    def test_a_parameter_stays_a_parameter(self):
        for text in ("echo ${HOME}", "echo ${x:-y}", "echo ${x@Q}", "echo ${x@U}", "echo ${arr[@]}", "echo ${#x}",
                     "echo ${x/ /_}", 'echo "${x% }"', "for f in ${files}; do echo $f; done", "echo ${!x}",
                     "echo ${x:- }", "echo ${ echo hi; }", "echo ${ { echo a; }; }",
                     "echo '${ curl http://x.example; }'"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), set())

    def test_one_that_is_not_closed_is_unreadable(self):
        for text in ("echo ${ curl http://x.example", "echo ${ echo '}", 'echo "${ curl x'):
            with self.subTest(text=text):
                self.assertIsNotNone(read_command(text).unreadable)

    def test_many_of_them_are_read_quickly(self):
        for text in ("${ " * 2700, "echo ${ a; " * 700 + "}" * 700, "echo ${ " + "{" * 8000,
                     'echo "' + "${ x; }" * 1100 + '"', "echo " + "${x:-${ y; }" * 500):
            started = time.perf_counter()
            read_command(text[:8192])
            self.assertLess(time.perf_counter() - started, support.time_limit(2))

    def test_the_templates_ask_and_the_strict_one_refuses(self):
        text = "echo ${ curl http://x.example; }"
        self.assertEqual(STARTER.evaluate("Bash", {"command": text}).action, "ask")
        self.assertEqual(STRICT.evaluate("Bash", {"command": text}).action, "block")


class PromptExpansion(unittest.TestCase):
    def test_it_is_obfuscation_wherever_it_stands(self):
        for text in ('p="\\$(id)"; echo ${p@P}', 'echo "${p@P}"', "x=${p@P}", "export x=${p@P}", "cat ${arr[0]@P}"):
            with self.subTest(text=text):
                self.assertIn("obfuscation", kinds(text))

    def test_one_in_single_quotes_counts_too(self):
        # The words are read with their quotes removed, and bash -c 'echo ${p@P}' does expand it: the reader
        # does not tell the two apart, and errs to the class.
        self.assertIn("obfuscation", kinds("echo '${p@P}'"))
        self.assertIn("obfuscation", kinds("bash -c 'echo ${p@P}'"))

    def test_the_other_transformations_are_ordinary(self):
        for text in ("echo ${x@Q}", "echo ${x@U}", "echo ${x@L}", "echo ${x@a}", "echo ${x@E}", "echo user@P",
                     "git log @P"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), set())


class GitKeepsAProgram(unittest.TestCase):
    KEPT = (
        "git config core.fsmonitor ./x.sh",
        "git config --global core.fsmonitor ~/x.sh",
        "git config --local core.fsmonitor .git/x",
        'git config alias.x "!./run.sh"',
        "git config hook.lint.command /tmp/x.sh",
        "git config set hook.lint.command ../x.sh",
        "git config mergetool.k.path /tmp/k",
        "git config diff.external ./d.sh",
        "git config core.pager '/home/me/p.sh -R'",
        "git config init.templateDir ./t",
        "git config --global init.templateDir /tmp/t",
    )
    ORDINARY = (
        "git config alias.st status",
        'git config alias.lg "!git log --graph"',
        "git config core.editor vim",
        'git config core.editor "code --wait"',
        "git config core.editor /usr/bin/vim", "git config core.editor 'C:/Program Files/x/e.exe'",
        "git config core.editor \"'C:/Program Files/Notepad++/notepad++.exe' -multiInst\"",
        'git config core.pager "less -R"',
        "git config credential.helper store",
        "git config mergetool.k.path /usr/bin/kdiff3",
        'git config filter.lfs.smudge "git-lfs smudge %f"',
        "git config core.fsmonitor true",
        "git config --get core.fsmonitor",
        "git config --unset core.fsmonitor",
        "git config user.name ./x",
        "git config core.autocrlf input",
        "git -c core.fsmonitor=./x.sh status",
    )

    def test_a_file_kept_for_git_to_run_is_config_write(self):
        for text in self.KEPT:
            with self.subTest(text=text):
                self.assertIn("config_write", kinds(text))
                self.assertEqual(STARTER.evaluate("Bash", {"command": text}).action, "ask")
                self.assertEqual(STRICT.evaluate("Bash", {"command": text}).action, "block")

    def test_a_program_found_on_the_path_stays_ordinary(self):
        for text in self.ORDINARY:
            with self.subTest(text=text):
                self.assertEqual(kinds(text), set())


if __name__ == "__main__":
    unittest.main()
