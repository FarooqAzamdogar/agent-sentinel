"""staged_files.py: the credential files a `git add` of everything would stage, for a command section's
"staging": "read": which files count, which git ignores (compared with git itself where it is installed), which
lines are read, and the key in a policy."""

import os
import shutil
import subprocess
import unittest

import support
from cli_support import IsolatedHomeTest
from agent_sentinel import commands, staged_files
from agent_sentinel.policy import Policy, PolicyError

KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
GIT = shutil.which("git")


class RepositoryTest(IsolatedHomeTest):
    def setUp(self):
        super().setUp()
        (self.project / ".git").mkdir()

    def put(self, name, text="x\n"):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
        return path

    def swept(self, *starts, forced=False, folder=None):
        return staged_files.swept_in(str(folder or self.project), list(starts) or ["."], forced)

    def read(self, text, folder=None):
        with commands.run_as(folder=str(folder or self.project)):
            return commands.read_command(text, "bash", staging=True)

    def staged(self, text, folder=None):
        return [finding.evidence for finding in self.read(text, folder).findings
                if finding.kind == commands.SECRET_READ and "stages" in finding.evidence]


class WhichFilesHoldACredential(RepositoryTest):
    def test_each_kind_is_told_by_its_name_and_then_by_what_it_holds(self):
        holds = {
            ".env": "DATABASE_PASSWORD=hunter2hunter2\n", "config/.env.production": "export API_TOKEN='abcd1234'\n",
            "keys/id_ed25519": KEY, "deploy/server.pem": "-----BEGIN RSA PRIVATE KEY-----\nabc\n", "certs/site.pfx": "x",
            "app/release.jks": "x", "vault.kdbx": "x", "office.ovpn": "x", "x/.npmrc": "//r.example/:_authToken=abc\n",
            ".pypirc": "[pypi]\nusername = u\npassword = p\n", ".netrc": "machine x login u password p\n",
            ".git-credentials": "https://u:p@github.com\n", ".pgpass": "h:5432:db:u:p\n", ".htpasswd": "u:$apr1$x\n",
            ".aws/credentials": "[default]\naws_access_key_id = A\n", ".docker/config.json": '{"auths": {"r": {}}}',
            ".kube/config": "users:\n- user:\n    token: abc\n", ".claude/.credentials.json": "{}\n",
        }
        for name, text in holds.items():
            self.put(name, text)
        self.assertEqual(sorted(self.swept()), sorted(holds))

    def test_a_file_named_so_that_holds_none_is_not_counted(self):
        for name, text in {
            ".env": "PORT=3000\nNODE_ENV=development\n", ".env.example": "API_TOKEN=change-me-please\n",
            ".env.sample": "SECRET=xxxxxxxx\n", ".npmrc": "registry=https://registry.npmjs.org/\nsave-exact=true\n",
            "keys/id_rsa.pub": "ssh-rsa AAAA\n", "certs/ca.pem": "-----BEGIN CERTIFICATE-----\nabc\n",
            "id_rsa": "not a key\n", "android/debug.keystore": "x", ".docker/config.json": '{"experimental": "on"}',
            ".kube/config": "clusters: []\n", ".pypirc": "[distutils]\nindex-servers = pypi\n", "notes.txt": KEY,
            "src/env.py": "API_TOKEN = 'abcd1234'\n", ".git-credentials": "# none\n",
        }.items():
            self.put(name, text)
        self.assertEqual(self.swept(), [])

    def test_a_link_and_a_folder_named_like_a_key_are_none(self):
        (self.project / "id_rsa").mkdir()
        self.assertFalse(staged_files.holds_a_credential(str(self.project / "id_rsa"), "id_rsa", "project"))
        self.assertFalse(staged_files.holds_a_credential(str(self.project / "missing.pem"), "missing.pem", "project"))


class WhichFilesGitIgnores(RepositoryTest):
    PATTERNS = (
        "# a comment\n\nbuild/\n*.log\n!keep.log\n/top.pem\nsub/**/tmp/\n.env.local\n[Tt]humbs.db\n"
        "docs/*.pem\n**/cache/\nvendor/**\n!vendor/keep/\nname with space.key\ntrailing.key   \n\\!bang.key\n"
        "a?c.key\n/anchored/dir\nlogs/**/debug.key\n"
    )
    FILES = (
        ".env", ".env.local", "top.pem", "sub/top.pem", "build/.env", "src/build/.env", "sub/a/tmp/.env",
        "sub/tmp/.env", "sub/a/b/tmp/x.pem", "docs/x.pem", "docs/deep/x.pem", "cache/id_rsa", "a/b/cache/id_rsa",
        "vendor/x/id_rsa", "vendor/keep/id_rsa", "name with space.key", "trailing.key", "!bang.key", "abc.key",
        "a/c.key", "abbc.key", "anchored/dir/id_rsa", "x/anchored/dir/id_rsa", "logs/debug.key", "logs/a/b/debug.key",
        "nested/id_rsa", "nested/skip/id_rsa", "nested/skip/keep.pem", "keys/Thumbs.db", "deep/a/b/c/d/id_ed25519",
    )

    def build(self):
        self.put(".gitignore", self.PATTERNS)
        self.put("nested/.gitignore", "skip/\n!keep.pem\n")
        for name in self.FILES:
            text = "API_TOKEN=abcd1234\n" if name.endswith(".env") or ".env." in name else KEY
            self.put(name, text)

    def test_the_patterns_are_read_as_gitignore_describes_them(self):
        self.build()
        self.assertEqual(sorted(self.swept()), sorted([
            ".env", "sub/top.pem", "docs/deep/x.pem", "a/c.key", "abbc.key", "x/anchored/dir/id_rsa",
            "nested/id_rsa", "deep/a/b/c/d/id_ed25519",
        ]))

    @unittest.skipIf(GIT is None, "git is not installed")
    def test_the_walk_agrees_with_what_git_itself_would_stage(self):
        shutil.rmtree(self.project / ".git")
        environ = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run([GIT, "init", "-q", str(self.project)], check=True, env=environ)
        self.build()
        listed = subprocess.run([GIT, "-C", str(self.project), "add", "-A", "--dry-run"], check=True, env=environ,
                                capture_output=True, text=True).stdout
        by_git = {line[len("add '"):-1] for line in listed.splitlines() if line.startswith("add '")}
        credentials = {name for name in self.FILES}
        self.assertEqual(set(self.swept()), by_git & credentials)
        # And the other way: every credential file git leaves out, the walk leaves out too.
        self.assertEqual(credentials - by_git, credentials - set(self.swept()))

    def test_the_exclude_file_of_the_repository_and_the_person_s_own_are_used(self):
        self.put(".env", "API_TOKEN=abcd1234\n")
        self.put("id_rsa", KEY)
        self.put(".git/info/exclude", ".env\n")
        self.assertEqual(self.swept(), ["id_rsa"])
        (self.user / ".config" / "git").mkdir(parents=True)
        (self.user / ".config" / "git" / "ignore").write_text("id_rsa\n", encoding="utf-8")
        self.assertEqual(self.swept(), [])
        (self.user / ".gitconfig").write_bytes(b"[core]\r\n\texcludesFile = ~/my-ignores\r\n")
        self.assertEqual(self.swept(), ["id_rsa"])  # the file the setting names is used, not the default one
        (self.user / "my-ignores").write_text("id_*\n", encoding="utf-8")
        self.assertEqual(self.swept(), [])

    def test_with_force_nothing_is_left_out(self):
        self.put(".gitignore", ".env\nkeys/\n")
        self.put(".env", "API_TOKEN=abcd1234\n")
        self.put("keys/id_rsa", KEY)
        self.assertEqual(self.swept(), [])
        self.assertEqual(sorted(self.swept(forced=True)), [".env", "keys/id_rsa"])

    def test_a_repository_inside_and_the_git_folder_are_not_entered(self):
        self.put(".git/id_rsa", KEY)
        self.put("inner/.git/HEAD", "ref: refs/heads/main\n")
        self.put("inner/id_rsa", KEY)
        self.put("outer/id_rsa", KEY)
        self.assertEqual(self.swept(), ["outer/id_rsa"])

    def test_a_folder_in_no_repository_and_a_start_outside_one_give_nothing(self):
        outside = self.folder / "elsewhere"
        outside.mkdir()
        (outside / "id_rsa").write_text(KEY, encoding="utf-8")
        self.assertEqual(staged_files.swept_in(str(outside), ["."]), [])
        self.assertEqual(self.swept(".."), [])
        self.assertIsNone(staged_files.repository_top(str(outside)))

    def test_a_pattern_this_reading_cannot_use_is_passed_over(self):
        rules = staged_files.IgnoreRules()
        self.put(".gitignore", "[z-a].key\n" + "x" * 600 + "\n*.pem\n")
        rules.add_file(str(self.project / ".gitignore"), "")
        self.assertEqual(len(rules.rules), 1)
        self.assertTrue(rules.ignored("a.pem", False))

    def test_the_bounds_hold(self):
        for number in range(staged_files.MAX_IGNORE_FILES + 20):
            self.put(f"d{number}/.gitignore", "nothing\n")
        deep = "/".join(f"l{level}" for level in range(staged_files.MAX_DEPTH + 3))
        self.put(f"{deep}/id_rsa", KEY)
        self.put("id_rsa", KEY)
        self.assertEqual(self.swept(), ["id_rsa"])  # the key below MAX_DEPTH folders is not reached


class TheLinesThatAreRead(RepositoryTest):
    def setUp(self):
        super().setUp()
        self.put(".env", "DATABASE_PASSWORD=hunter2hunter2\n")
        self.put("sub/deep/id_rsa", KEY)
        self.put("README.md", "# x\n")

    def test_an_add_of_everything_is_a_read_of_the_credential_files_it_stages(self):
        for text in ("git add -A", "git add --all", "git add .", "git add *", "git add :/", "git add -Av",
                     "git -c core.autocrlf=false add .", "cd . && git add -A && git commit -m x", "git add . sub"):
            with self.subTest(text=text):
                staged = self.staged(text)
                self.assertEqual(len(staged), 1)
                self.assertEqual(staged[0], "stages 2 credential file(s) that git does not ignore: '.env', "
                                            "'sub/deep/id_rsa'")

    def test_an_add_of_a_folder_is_read_for_that_folder(self):
        staged = self.staged("git add sub")
        self.assertEqual(len(staged), 1)
        self.assertIn("stages 1 credential file(s)", staged[0])
        self.assertEqual(len(self.staged("git -C sub add .")), 1)
        self.assertEqual(len(self.staged("git add .", folder=self.project / "sub")), 1)

    def test_lines_that_stage_nothing_new_or_name_their_files_are_not_read(self):
        for text in ("git add -u", "git add --update .", "git add -p", "git add -n .", "git commit -am x",
                     "git add README.md", "git status", "git add $FILES", "git stash -u", "echo git add -A",
                     "git add missing-folder", "git diff"):
            with self.subTest(text=text):
                self.assertEqual(self.staged(text), [])

    def test_ignored_files_are_staged_only_with_force(self):
        self.put(".gitignore", ".env\nsub/\n")
        self.assertEqual(self.staged("git add -A"), [])
        staged = self.staged("git add -f .")
        self.assertEqual(len(staged), 1)
        self.assertIn("ignored or not (--force)", staged[0])

    def test_without_the_setting_or_a_known_folder_the_line_is_as_before(self):
        with commands.run_as(folder=str(self.project)):
            self.assertEqual(commands.read_command("git add -A", "bash").findings, ())
        self.assertEqual(commands.read_command("git add -A", "bash", staging=True).findings, ())

    def test_more_files_than_are_named_are_counted(self):
        for number in range(staged_files.MAX_NAMED + 3):
            self.put(f"k{number}/id_rsa", KEY)
        staged = self.staged("git add -A")
        self.assertIn(f"stages {staged_files.MAX_NAMED + 5} credential file(s)", staged[0])
        self.assertTrue(staged[0].endswith("and 5 more"), staged[0])
        self.assertLessEqual(len(staged[0]), 120)


class TheKeyInAPolicy(RepositoryTest):
    def policy(self, **command):
        return Policy.from_dict({"default": "block", "tools": {"Bash": {
            "action": "allow", "command": {"ask_classes": ["secret_read"], **command}}}})

    def test_the_rule_reads_the_folder_only_when_asked_to(self):
        self.put(".env", "DATABASE_PASSWORD=hunter2hunter2\n")
        asked = self.policy(staging="read").tools[0].command
        plain = self.policy().tools[0].command
        self.assertEqual((asked.staging, plain.staging), ("read", "skip"))
        with commands.run_as(folder=str(self.project)):
            self.assertIn(commands.SECRET_READ, asked.found(asked.reading({"command": "git add -A"})))
            self.assertNotIn(commands.SECRET_READ, plain.found(plain.reading({"command": "git add -A"})))

    def test_another_value_is_refused(self):
        with self.assertRaises(PolicyError):
            self.policy(staging="yes")
        with self.assertRaises(ValueError):
            commands.CommandRule(staging="always")


if __name__ == "__main__":
    unittest.main()
