"""The token formats added to the secret guard in 0.52, each from the public gitleaks rule of that name."""
import time
import unittest

import support  # noqa: F401  (sets up the import path)
from agent_sentinel import leaks
from agent_sentinel.leaks import BUILT_IN, Found, SecretGuard, find_secrets, redact

HEX = "0123456789abcdef"
URLSAFE = "aB3_cD4-eF5"


def body(length, alphabet="a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXyZ"):
    """A made-up token body of `length` characters, varied like a generated one."""
    return (alphabet * (length // len(alphabet) + 1))[:length]


# One made-up example of each format (none of them is a real credential).
TOKENS = {
    "Artifactory token": "AKCp" + body(69),
    "Adobe client secret": "p8e-" + body(32, "abc123def456"),
    "Cloudflare Origin CA key": "v1.0-" + body(24, HEX) + "-" + body(146, HEX[::-1]),
    "Clojars token": "CLOJARS_" + body(60, "abc123def456gh"),
    "Duffel token": "duffel_test_" + body(43, URLSAFE),
    "Dynatrace token": "dt0c01." + body(24, "ABC123DEF456") + "." + body(64),
    "EasyPost API key": "EZAK" + body(54),
    "Facebook access token": "EAAC" + body(120),
    "Frame.io token": "fio-u-" + body(64, URLSAFE),
    "Infracost API key": "ico-" + body(32),
    "MaxMind license key": body(6) + "_" + body(29, "Zy9Xw8Vu7") + "_mmk",
    "Octopus Deploy API key": "API-" + body(26, "ABC123DEF456GH7"),
    "OpenShift token": "sha256~" + body(43, URLSAFE),
    "Prefect API key": "pnu_" + body(36),
    "ReadMe API key": "rdme_" + body(70, "abc123xyz789"),
    "RubyGems API key": "rubygems_" + body(48, HEX),
    "Scalingo token": "tk-us-" + body(48, URLSAFE),
    "Brevo API key": "xkeysib-" + body(64, HEX) + "-" + body(16),
    "Shippo token": "shippo_live_" + body(40, HEX),
    "Sourcegraph token": "sgp_" + body(16, HEX) + "_" + body(40, HEX[::-1]),
    "Square token": "sq0atp-" + body(22, URLSAFE),
    "1Password secret key": "A3-ABC123-DEF456GHJ78-AB12C-DE34F-GH56J",
}
OTHER_FORMS = {
    "Artifactory token": "cmVmdGtu" + body(56),
    "EasyPost API key": "EZTK" + body(54),
    "Facebook access token": "EAAM" + body(200),
    "Duffel token": "duffel_live_" + body(43, URLSAFE),
    "Shippo token": "shippo_test_" + body(40, HEX),
    "Sourcegraph token": "sgp_local_" + body(40, HEX),
    "Square token": "sq0csp-" + body(43, URLSAFE),
    "1Password secret key": "A3-ABC123-DEF456-GHJ78-AB12C-DE34F-GH56J",
}
REDACTED_ONLY = {
    "Twilio API key": "SK" + body(32, HEX),
    "Microsoft Entra client secret": "xY7" + "8Q~" + body(34, "aB3.cD4_eF5~"),
}


class TokenFormatsAddedIn052(unittest.TestCase):
    def test_each_format_is_found_and_redacted_whole(self):
        for kind, token in [*TOKENS.items(), *OTHER_FORMS.items(), ("Sourcegraph token", "sgp_" + body(40, HEX))]:
            with self.subTest(kind=kind, token=token[:16]):
                self.assertEqual(find_secrets(f"value: {token} "), [kind])
                self.assertEqual(redact(f"value: {token} "), f"value: [redacted {kind}] ")
                self.assertEqual(redact(f'{{"key": "{token}"}}'), f'{{"key": "[redacted {kind}]"}}')

    def test_the_shapes_without_a_fixed_start_are_only_redacted(self):
        for kind, token in REDACTED_ONLY.items():
            with self.subTest(kind=kind):
                self.assertEqual(find_secrets(f"value: {token} "), [])
                self.assertEqual(SecretGuard().find(token, redaction_only=True), [Found(kind, BUILT_IN, blocks=False)])
                self.assertEqual(SecretGuard().redact(f"value: {token} "), f"value: [redacted {kind}] ")

    def test_placeholders_and_look_alikes_are_left_alone(self):
        ordinary = [
            "AKCp" + "x" * 69, "p8e-" + "x" * 32, "v1.0-" + "0" * 24 + "-" + "0" * 146, "CLOJARS_" + "x" * 60,
            "duffel_test_" + "x" * 43, "dt0c01." + "X" * 24 + "." + "X" * 64, "EZAK" + "X" * 54,
            "EAAC" + "x" * 120, "fio-u-" + "x" * 64, "MaxMind key: XXXXXX_" + "X" * 29 + "_mmk",
            "API-" + "X" * 26, "sha256~" + "x" * 43, "pnu_" + "x" * 36, "rdme_" + "x" * 70,
            "rubygems_" + "0" * 48, "tk-us-" + "x" * 48, "xkeysib-" + "0" * 64 + "-" + "x" * 16,
            "shippo_live_" + "0" * 40, "sgp_" + "0" * 40, "sq0atp-" + "x" * 22, "A3-XXXXXX-XXXXXXXXXXX-XXXXX-XXXXX-XXXXX",
            # An icon file named by its hash, a version string and a container digest in the usual form.
            "/static/ico-" + body(32, HEX) + ".png", "release v1.0-beta of the tool", "image@sha256:" + body(64, HEX),
            "the TASK" + body(32, HEX) + " id", "SK" + "0" * 32, "abc1Q~" + "x" * 34,
        ]
        for text in ordinary:
            with self.subTest(text=text[:40]):
                self.assertEqual(find_secrets(text), [])
                self.assertEqual(redact(text), text)
                self.assertEqual(SecretGuard().find(text, redaction_only=True), [])

    def test_a_token_inside_a_longer_word_is_not_a_match(self):
        for kind, token in TOKENS.items():
            if kind == "MaxMind license key":
                continue
            with self.subTest(kind=kind):
                self.assertNotIn(kind, find_secrets("x9" + token))

    def test_every_format_is_searched_when_its_text_is_there(self):
        for token in [*TOKENS.values(), *OTHER_FORMS.values(), *REDACTED_ONLY.values()]:
            matching = {item.kind for item in leaks._FORMATS if item.pattern.search(token)}
            searched = {item.kind for item in leaks._formats_that_may_be_in(token)}
            with self.subTest(token=token[:16]):
                self.assertTrue(matching)
                self.assertLessEqual(matching, searched)

    def test_the_search_for_any_start_finds_what_a_plain_alternation_finds(self):
        import random
        import re

        plain = re.compile("|".join(re.escape(needle) for needle in leaks._NEEDLES))
        tree = re.compile(leaks._any_of(leaks._NEEDLES))
        rng = random.Random(52)
        letters = "".join(sorted(set("".join(leaks._NEEDLES)))) + " xyz"
        texts = [f"a {needle} b" for needle in leaks._NEEDLES] + [needle[:-1] for needle in leaks._NEEDLES]
        texts += ["".join(rng.choice(letters) for _ in range(rng.randrange(1, 12))) for _ in range(5000)]
        for text in texts:
            with self.subTest(text=text):
                found = plain.search(text)
                self.assertEqual(tree.search(text) is not None, found is not None)
        self.assertEqual(leaks._any_of(["ab", "abc", "ad"]), "a(?:b|d)")

    def test_hostile_input_stays_fast(self):
        cases = {
            "many Facebook starts": "EAAC" * 250_000,
            "a Facebook start and a long run": "EAAC" + "a1B" * 330_000,
            "many MaxMind ends": "abcdef_" + "a" * 29 + "_mmk " * 200_000,
            "a long run before a MaxMind end": "a" * 1_000_000 + "_mmk",
            "many Entra marks": "abc1Q~" * 170_000,
            "many Square starts": "sq0atp-" * 140_000,
            "many Twilio starts": " SK" * 330_000,
            "many 1Password starts": "A3-ABC123-" * 100_000,
        }
        guard = SecretGuard()
        for name, text in cases.items():
            with self.subTest(case=name):
                start = time.process_time()
                guard.find(text, redaction_only=True)
                guard.redact(text)
                self.assertLess(time.process_time() - start, 5.0)


class DecoysDoNotHideATokenIn052(unittest.TestCase):
    GITHUB = "ghp_" + body(36)

    def test_a_long_form_start_before_a_github_token_does_not_hide_it(self):
        # "ghs_1_" made the long App-installation form match over the real token, and its rejection hid it.
        for text in (f"https://example.com/?d=ghs_1_{self.GITHUB}", f"ghs_abc_{self.GITHUB}x",
                     f"ghs_1_ghs_{body(36)}"):
            with self.subTest(text=text[:24]):
                self.assertEqual(find_secrets(text), ["GitHub token"])
                self.assertNotIn(self.GITHUB[4:20], redact(text))

    def test_a_kind_with_two_rows_is_named_once(self):
        self.assertEqual(find_secrets(f"{self.GITHUB} and ghs_{body(36)}"), ["GitHub token"])

    def test_a_placeholder_part_after_a_slack_webhook_secret_does_not_hide_it(self):
        url = "https://hooks.slack.com/services/T01ABCDEF/B02GHIJKL/" + body(24)
        for text in (url, url + "/XXXXXXXX", url + "/x"):
            with self.subTest(text=text[-12:]):
                self.assertEqual(find_secrets(text), ["Slack webhook URL"])
        placeholder = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
        self.assertEqual(find_secrets(placeholder), [])
        self.assertEqual(redact(placeholder), placeholder)


if __name__ == "__main__":
    unittest.main()
