"""Wallet secrets and payment numbers in the secret guard (0.39): BIP-39 seed phrases, WIF and extended
private keys by their Base58Check checksum, and (with secrets.payment_numbers) card numbers and IBANs."""

import hashlib
import tempfile
import time
import unittest
from pathlib import Path

import support  # noqa: F401  (puts the project folder on sys.path)
from agent_sentinel import Firewall, Policy, wallets
from agent_sentinel.leaks import SecretGuard, find_secrets, redact
from agent_sentinel.policy import PolicyError

# Test vectors from BIP-39 (trezor/python-mnemonic vectors.json) and BIP-32 (test vector 1, master key).
SEED_12 = " ".join(["abandon"] * 11 + ["about"])
SEED_12_B = "legal winner thank year wave sausage worth useful legal winner thank yellow"
SEED_24 = " ".join(["abandon"] * 23 + ["art"])
SEED_18 = "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic " \
          "avoid letter always"
XPRV = ("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBx"
        "rMPHi")
WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
WIF_COMPRESSED = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617"
CARD = "4111 1111 1111 1111"
IBAN = "DE89 3704 0044 0532 0130 00"


class WordList(unittest.TestCase):
    def test_the_bundled_list_is_bip39_english(self):
        words = wallets._BIP39_ENGLISH.split()
        self.assertEqual(len(words), 2048)
        self.assertEqual(hashlib.sha256(("\n".join(words) + "\n").encode()).hexdigest(), wallets.WORD_LIST_SHA256)


class SeedPhrases(unittest.TestCase):
    def test_test_vectors_are_found(self):
        for phrase in (SEED_12, SEED_12_B, SEED_18, SEED_24, SEED_12.upper(), SEED_12.replace(" ", "\n"),
                       ", ".join(SEED_12.split()), " ".join(f"{n}. {w}" for n, w in enumerate(SEED_12.split(), 1))):
            with self.subTest(phrase=phrase[:40]):
                self.assertEqual(find_secrets(f"my backup: {phrase} (keep it safe)"), ["seed phrase"])

    def test_a_24_word_phrase_is_redacted_whole(self):
        self.assertEqual(redact(f"seed {SEED_24} end"), "seed [redacted seed phrase] end")

    def test_a_bad_checksum_and_other_text_pass(self):
        for text in (
            " ".join(["abandon"] * 12),                 # the checksum does not hold
            SEED_12_B.replace("yellow", "zoo"),
            " ".join(SEED_12.split()[:11]),             # eleven words
            "abandon ability able about above absent absorb abstract absurd abuse access accident",  # the list
            "The quick brown fox jumps over the lazy dog while the cat sleeps on a warm mat today.",
            SEED_12.replace(" ", "-"),                  # not words of a phrase
        ):
            with self.subTest(text=text[:40]):
                self.assertEqual(find_secrets(text), [])

    def test_a_phrase_among_a_few_list_words_is_found(self):
        self.assertTrue(wallets.seed_phrases(f"wallet phrase word {SEED_12_B} again"))

    def test_hostile_runs_are_read_quickly(self):
        for text in ("abandon ability " * 60_000, ("abandon " * 24 + "x ") * 8_000, "zoo " * 200_000):
            started = time.perf_counter()
            wallets.seed_phrases(text)
            self.assertLess(time.perf_counter() - started, support.time_limit(5))


class Base58Keys(unittest.TestCase):
    def test_keys_with_a_good_checksum_are_found(self):
        self.assertEqual(find_secrets(f"key={WIF}"), ["WIF private key"])
        self.assertEqual(find_secrets(f"key: {WIF_COMPRESSED}."), ["WIF private key"])
        self.assertEqual(find_secrets(XPRV), ["extended private key"])
        self.assertEqual(redact(f"use {XPRV} now"), "use [redacted extended private key] now")

    def test_a_changed_character_or_a_public_key_passes(self):
        self.assertEqual(find_secrets(WIF[:-1] + "K"), [])
        self.assertEqual(find_secrets(XPRV[:-1] + "j"), [])
        xpub = ("xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1"
                "EGMcet8")
        self.assertEqual(find_secrets(xpub), [])
        self.assertEqual(find_secrets("K" * 52), [])

    def test_base58check(self):
        self.assertIsNone(wallets.base58check("0OIl"))
        self.assertIsNone(wallets.base58check("1111"))
        self.assertEqual(wallets.base58check(WIF)[:1], b"\x80")


class PaymentNumbers(unittest.TestCase):
    def test_only_with_the_setting(self):
        text = f"card {CARD}, iban {IBAN}"
        self.assertEqual(find_secrets(text), [])
        guard = SecretGuard(payment_numbers=True)
        self.assertEqual([found.kind for found in guard.find(text)], ["card number", "IBAN"])
        self.assertEqual(guard.redact(text), "card [redacted card number], iban [redacted IBAN]")

    def test_checks(self):
        for number in ("4111111111111111", "4111-1111-1111-1111", "378282246310005", "5555555555554444",
                       "6011111111111117"):
            with self.subTest(number=number):
                self.assertTrue(wallets.card_number(number))
        for number in ("4111111111111112", "1234567890123452", "4444444444444444", "4111 1111-1111 1111"):
            with self.subTest(number=number):
                self.assertFalse(wallets.card_number(number))
        self.assertTrue(wallets.iban(IBAN))
        self.assertTrue(wallets.iban("GB82 WEST 1234 5698 7654 32"))
        self.assertFalse(wallets.iban("DE88 3704 0044 0532 0130 00"))
        self.assertFalse(wallets.iban("ZZ89 3704 0044 0532 0130 00"))


class InThePolicy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def firewall(self, secrets):
        policy = Policy.from_dict({"default": "allow", "secrets": secrets})
        return Firewall(policy, audit_path=self.folder / f"audit-{len(list(self.folder.iterdir()))}.jsonl")

    def test_wallet_secrets_are_refused_by_default(self):
        firewall = self.firewall({})
        for value in (SEED_12, WIF, XPRV):
            decision = firewall.check_call("send", {"text": value})
            self.assertEqual((decision.allowed, decision.rule), (False, "secrets"))
        self.assertTrue(firewall.check_call("pay", {"card": CARD}).allowed)

    def test_payment_numbers_when_asked_for_in_text_and_in_numbers(self):
        firewall = self.firewall({"payment_numbers": True})
        self.assertEqual(firewall.check_call("pay", {"card": CARD}).rule, "secrets")
        self.assertEqual(firewall.check_call("pay", {"card": 4111111111111111}).rule, "secrets")
        self.assertEqual(firewall.check_call("pay", {"to": IBAN}).rule, "secrets")
        self.assertTrue(firewall.check_call("pay", {"amount": 1234567890123}).allowed)

    def test_the_setting_must_be_true_or_false(self):
        with self.assertRaises(PolicyError):
            Policy.from_dict({"secrets": {"payment_numbers": "yes"}})


if __name__ == "__main__":
    unittest.main()
