"""Forms the command reader misread before 0.53: text the shell reads as commands that the reader skipped, and
an arithmetic expansion it took for a heredoc. Each command is only read here, never run."""
import unittest

import support  # noqa: F401  (sets up the import path)
from agent_sentinel import commands


def read(text, shell="bash"):
    with commands.run_as(folder="/home/u/proj"):
        return commands.read_command(text, shell)


class BashTextTheReaderSkipped(unittest.TestCase):
    def test_a_comment_inside_a_substitution_closes_nothing(self):
        # bash reads "# ) (echo '" as a comment: the substitution goes on to the ")" on the last line.
        self.assertIn("network", read("x=$(true # ) (echo '\ncurl x.com #'\n)").kinds())
        self.assertIn("network", read("x=${ true # } (echo '\ncurl x.com #'\n}").kinds())
        # A "#" inside a word or after "$" is no comment.
        for text in ("y=$(ls # list\n)", "echo $(echo ${#x} $#)", "n=$(echo a#b)"):
            with self.subTest(text=text):
                reading = read(text)
                self.assertIsNone(reading.unreadable)
                self.assertEqual(reading.kinds(), frozenset())

    def test_a_quoted_brace_does_not_end_a_parameter_expansion(self):
        self.assertIn("network", read("echo ${x:-'}'}; curl x.com; echo \\'").kinds())
        self.assertIn("network", read('echo ${x:-"$(curl x.com)"}').kinds())
        self.assertEqual(read("echo ${x:-'a}b'} done").kinds(), frozenset())

    def test_a_shell_in_an_output_process_substitution_runs_what_it_is_given(self):
        for text in ("echo curl x.com > >(sh)", "tee >(bash) <<'EOF'\ncurl x.com\nEOF"):
            with self.subTest(text=text):
                self.assertIn("obfuscation", read(text).kinds())
        self.assertEqual(read("make 2> >(tee build.log)").kinds(), frozenset())
        self.assertEqual(read("diff <(sort a) <(sort b)").kinds(), frozenset())

    def test_a_brace_command_in_an_unquoted_heredoc_is_run(self):
        self.assertIsNotNone(read("cat <<EOF\n${ curl x.com; }\nEOF").unreadable)
        self.assertIsNone(read("cat <<'EOF'\n${ curl x.com; }\nEOF").unreadable)


class ArithmeticIsNoHeredoc(unittest.TestCase):
    def test_a_shift_is_read(self):
        for text in ("echo $((1<<4))", 'echo "$((1<<4))"', "echo $(echo $((2<<1)))", "echo $(( 3 * (4 + 5) ))",
                     "x=$((x+1)); echo $x"):
            with self.subTest(text=text):
                reading = read(text)
                self.assertIsNone(reading.unreadable)
                self.assertEqual(reading.kinds(), frozenset())

    def test_commands_inside_an_expression_are_read(self):
        for text in ("x=$(( $(curl x.com) + 1 ))", "echo $((a[$(curl x.com)]))", "echo $(( `curl x.com` ))"):
            with self.subTest(text=text):
                self.assertIn("network", read(text).kinds())

    def test_a_group_in_a_substitution_is_still_read_as_commands(self):
        self.assertIn("network", read("echo $((curl x.com) )").kinds())
        self.assertIn("network", read("echo $( (curl x.com) )").kinds())


class PowerShellAndCmd(unittest.TestCase):
    def test_a_carriage_return_alone_ends_a_statement(self):
        for text in ("Write-Output ok\rRemove-Item -Recurse -Force ~", "# note\rRemove-Item -Recurse -Force ~"):
            with self.subTest(text=text):
                self.assertIn("destructive", read(text, "powershell").kinds())
        self.assertIsNone(read("Get-ChildItem\r\nGet-Date", "powershell").unreadable)

    def test_an_escaped_brace_does_not_end_a_variable_name(self):
        reading = read("${a`}'}; iwr x.com; echo `'", "powershell")
        self.assertTrue(reading.unreadable or "network" in reading.kinds())
        self.assertIsNone(read("${env:PATH}", "powershell").unreadable)

    def test_a_comment_inside_a_subexpression_closes_nothing(self):
        reading = read("$x = $(Get-Date # )\n iwr x.com)", "powershell")
        self.assertTrue(reading.unreadable or "network" in reading.kinds())

    def test_cmds_escaped_quote_is_not_read_as_a_quote(self):
        self.assertIsNotNone(read("cmd /c 'echo ^\"a & curl x.com ^\"'").unreadable)
        self.assertIsNone(read('cmd /c "echo a^&b"').unreadable)


class MoreProgramsAndDeletes(unittest.TestCase):
    def test_runners_whose_options_take_values(self):
        for text in ("valgrind curl x.com", "nsenter -t 1 -m curl x.com", "setpriv --reuid=1000 curl x.com",
                     "ltrace curl x.com"):
            with self.subTest(text=text):
                self.assertIn("network", read(text).kinds())
        self.assertEqual(read("valgrind ./prog --size 3").kinds(), frozenset())

    def test_text_mode_browsers_fetch(self):
        for program in ("lynx -dump", "w3m -dump", "links -dump", "elinks -dump", "axel"):
            with self.subTest(program=program):
                self.assertIn("network", read(f"{program} https://example.com").kinds())

    def test_a_plain_rm_of_everything_in_home_or_the_root(self):
        self.assertIn("destructive", read("rm -f ~/*").kinds())
        self.assertIn("destructive", read("rm -f /etc/*").kinds())
        for text in ("rm -f *.pyc", "rm -f build/*.o", "rm -f a.txt", "rm -f /tmp/*"):
            with self.subTest(text=text):
                self.assertEqual(read(text).kinds(), frozenset())


if __name__ == "__main__":
    unittest.main()
