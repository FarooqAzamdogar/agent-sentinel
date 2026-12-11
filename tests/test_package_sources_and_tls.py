"""Commands that change what gets installed or trusted (0.34).

- A package manager told, in its own configuration, to fetch from another place
  is config_write: it changes every later install.
- An editor's extension installed from its command line is install.
- The class security_downgrade: a command or a variable that switches the check
  of a host's certificate off, but for a host of this machine. Only
  claude-code-strict refuses it.
"""

import unittest

from agent_sentinel import commands, fix_hints, templates
from agent_sentinel.firewall import Firewall
from agent_sentinel.policy import Policy


def kinds(line, shell="bash"):
    reading = commands.read_command(line, shell=shell)
    assert not reading.unreadable, reading.unreadable
    return sorted({finding.kind for finding in reading.findings})


class PackageSources(unittest.TestCase):
    def test_a_registry_or_index_set_for_later_installs_is_config_write(self):
        for line in ("npm config set registry https://evil.example", "npm config set @acme:registry https://x.example",
                     "pnpm set registry=https://evil.example", "yarn config set npmRegistryServer https://x.example",
                     "bun config set registry https://x.example",
                     "pip config set global.index-url https://evil.example/simple",
                     "pip3 config set install.extra-index-url https://x.example",
                     "python -m pip config set global.trusted-host x.example",
                     "poetry source add evil https://evil.example/simple", "conda config --add channels evil",
                     "conda config --set channel_alias https://x.example", "gem sources --add https://x.example"):
            with self.subTest(line=line):
                self.assertIn("config_write", kinds(line))

    def test_reading_and_other_keys_stay_ordinary(self):
        for line in ("npm config get registry", "npm config set fund false", "pip config list",
                     "pip config set global.timeout 60", "poetry source show", "conda config --show channels",
                     "gem sources --list"):
            with self.subTest(line=line):
                self.assertEqual(kinds(line), [])

    def test_editor_extensions_are_install(self):
        for line in ("code --install-extension evil.vsix", "cursor --install-extension=x.vsix",
                     "code-insiders --install-extension ms-python.python --force"):
            with self.subTest(line=line):
                self.assertEqual(kinds(line), ["install"])
        self.assertEqual(kinds("code --list-extensions"), [])
        self.assertEqual(kinds("code ."), [])


class SecurityDowngrade(unittest.TestCase):
    def test_switches_and_variables_are_a_downgrade(self):
        cases = [("curl -k https://evil.example", "bash"), ("curl -sSk https://evil.example", "bash"),
                 ("curl --insecure https://evil.example", "bash"),
                 ("wget --no-check-certificate https://x.example", "bash"),
                 ("git -c http.sslVerify=false clone https://x.example/r.git", "bash"),
                 ("git config --global http.sslverify false", "bash"),
                 ("NODE_TLS_REJECT_UNAUTHORIZED=0 node x.js", "bash"), ("export GIT_SSL_NO_VERIFY=1", "bash"),
                 ("env PYTHONHTTPSVERIFY=0 python x.py", "bash"),
                 ("pip install --trusted-host x.example foo", "bash"), ("npm config set strict-ssl false", "bash"),
                 ("npm install --strict-ssl=false", "bash"),
                 ("Invoke-WebRequest https://x.example -SkipCertificateCheck", "powershell"),
                 ("$env:NODE_TLS_REJECT_UNAUTHORIZED = '0'; node x.js", "powershell")]
        for line, shell in cases:
            with self.subTest(line=line):
                self.assertIn("security_downgrade", kinds(line, shell))

    def test_this_machine_and_the_checks_left_on_are_no_downgrade(self):
        for line in ("curl -k https://127.0.0.1:8443/health", "curl -k https://localhost/x",
                     "curl -o k https://x.example", "curl -sS https://x.example",
                     "NODE_TLS_REJECT_UNAUTHORIZED=1 node x.js", "git config http.sslVerify true",
                     "npm config set strict-ssl true", "pip install requests"):
            with self.subTest(line=line):
                self.assertNotIn("security_downgrade", kinds(line))

    def test_only_the_strict_template_refuses_it(self):
        line = {"command": "NODE_TLS_REJECT_UNAUTHORIZED=0 node x.js"}
        strict = Firewall(Policy.from_dict(templates.TEMPLATES["claude-code-strict"].policy)).check_call("Bash", line)
        self.assertEqual(strict.rule, "tools.Bash.command.security_downgrade")
        self.assertTrue(Firewall(Policy.from_dict(templates.TEMPLATES["claude-code"].policy)).check_call(
            "Bash", line).allowed)
        self.assertIn(commands.SECURITY_DOWNGRADE, commands.CLASSES)
        self.assertIn("security_downgrade", commands.CLASS_TEXT)

    def test_it_has_a_hint(self):
        hints = vars(fix_hints)
        texts = [value for value in hints.values() if isinstance(value, dict) and "security_downgrade" in value]
        self.assertTrue(texts)


if __name__ == "__main__":
    unittest.main()
