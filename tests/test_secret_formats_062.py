"""0.62: the private part of a PuTTY key file and a registry password in a Docker config."""

import base64
import json
import unittest

from agent_sentinel import Firewall, Policy
from agent_sentinel.leaks import SecretGuard

PRIVATE_LINES = "AAAAIGxq" + "Zr8vN3hT5yW1pK7mD2cF9bJ4sL6eR0aU3iO\nAbCd1234"
PPK = (
    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: work laptop\nPublic-Lines: 2\n"
    "AAAAC3NzaC1lZDI1NTE5AAAAIOk0bW1QpXo9Qm2kQ\nZ3hY7Nn8sJpE1Lw2RbV4\n"
    "Private-Lines: 2\n" + PRIVATE_LINES + "\nPrivate-MAC: 0f1e2d3c4b5a\n"
)


def docker_config(user=b"deploy", password=b"s3cr3t-" + b"Pass"):
    auth = base64.b64encode(user + b":" + password).decode()
    return json.dumps({"auths": {"registry.example.com": {"auth": auth}}}, indent=2)


def kinds(text):
    return [found.kind for found in SecretGuard().find(text)]


class PuttyKeyFile(unittest.TestCase):
    def test_the_private_lines_are_found_and_only_they_are_replaced(self):
        self.assertEqual(kinds(PPK), ["PuTTY private key"])
        redacted = SecretGuard().redact(PPK)
        self.assertNotIn("AbCd1234", redacted)
        self.assertIn("Private-Lines: 2\n[redacted PuTTY private key]\nPrivate-MAC:", redacted)
        self.assertIn("Public-Lines: 2\nAAAAC3NzaC1lZDI1NTE5", redacted)

    def test_written_in_json_or_with_windows_line_ends(self):
        self.assertEqual(kinds(json.dumps({"content": PPK})), ["PuTTY private key"])
        self.assertEqual(kinds(PPK.replace("\n", "\r\n")), ["PuTTY private key"])

    def test_text_that_names_the_field_is_left_alone(self):
        self.assertEqual(kinds("The Private-Lines: header says how many lines follow."), [])

    def test_a_call_carrying_one_is_refused(self):
        firewall = Firewall(Policy.from_dict({"default": "allow"}))
        self.assertFalse(firewall.check_call("upload", {"text": PPK}).allowed)


class DockerConfig(unittest.TestCase):
    def test_a_registry_password_is_found_and_only_the_value_is_replaced(self):
        config = docker_config()
        self.assertEqual(kinds(config), ["Docker registry password"])
        redacted = SecretGuard().redact(config)
        self.assertIn('"auth": "[redacted Docker registry password]"', redacted)
        self.assertIn("registry.example.com", redacted)

    def test_an_auth_value_that_is_no_user_and_password_is_left_alone(self):
        for text in ('{"auth": "Basic"}', '{"auth": "' + base64.b64encode(b"no colon here").decode() + '"}',
                     docker_config(password=b"ab"), docker_config(user=b""),
                     '{"auth": "' + base64.b64encode(b"user:\x00\x01binary").decode() + '"}'):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])

    def test_a_result_with_one_is_redacted(self):
        firewall = Firewall(Policy.from_dict({"default": "allow", "secrets": {"in_results": "redact"}}))
        checked = firewall.check_result("read_file", {"content": [{"type": "text", "text": docker_config()}]})
        self.assertTrue(checked.decision.allowed)
        self.assertNotIn(base64.b64encode(b"deploy:s3cr3t-" + b"Pass").decode(), json.dumps(checked.content))
        self.assertIn("[redacted Docker registry password]", json.dumps(checked.content))


if __name__ == "__main__":
    unittest.main()
