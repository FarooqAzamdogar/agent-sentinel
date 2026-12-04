"""digests.py gives what hashlib, hmac and secrets give, without loading OpenSSL into a hook call.

A session file, the audit log's hash chain and its MACs, the hook's state
files and the approval digests were all written with hashlib and hmac
before 0.11: the digests must be the very same, or a file of an older
version would read as damaged or tampered with.
"""

import hashlib
import hmac
import os
import random
import secrets
import subprocess
import sys
import unittest

from support import ROOT
from agent_sentinel import digests


def inputs():
    """Messages and keys of every length around SHA-256's block of 64 bytes, and a few large ones."""
    chooser = random.Random(20261204)
    lengths = [*range(0, 140), 255, 256, 1000, 4096, 65_537]
    return [bytes(chooser.getrandbits(8) for _ in range(length)) for length in lengths]


class TheSameDigests(unittest.TestCase):
    def test_sha256_is_hashlibs(self):
        for data in inputs():
            with self.subTest(length=len(data)):
                self.assertEqual(digests.sha256(data).hexdigest(), hashlib.sha256(data).hexdigest())
        whole = digests.sha256()
        for piece in inputs()[:40]:
            whole.update(piece)
        self.assertEqual(whole.hexdigest(), hashlib.sha256(b"".join(inputs()[:40])).hexdigest())

    def test_keyed_blake2b_is_hashlibs(self):
        for key in (b"", b"k", bytes(16), os.urandom(32), os.urandom(64)):
            for data in inputs()[:70]:
                with self.subTest(key=len(key), length=len(data)):
                    self.assertEqual(digests.blake2b(data, key=key, digest_size=8).hexdigest(),
                                     hashlib.blake2b(data, key=key, digest_size=8).hexdigest())

    def test_hmac_sha256_is_hmacs_for_keys_shorter_and_longer_than_a_block(self):
        messages = inputs()
        for key in [*inputs()[:140:7], *messages[-5:]]:  # 0 to 133 bytes, and keys far past the block of 64
            for message in messages[:12] + messages[-3:]:
                with self.subTest(key=len(key), length=len(message)):
                    self.assertEqual(digests.hmac_sha256(key, message),
                                     hmac.new(key, message, hashlib.sha256).hexdigest())

    def test_the_audit_logs_known_answer(self):
        # RFC 4231, test case 2: key "Jefe".
        self.assertEqual(digests.hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
                         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

    def test_token_hex_is_random_hex_of_the_length_asked(self):
        for size in (4, 8, 16):
            token = digests.token_hex(size)
            self.assertEqual(len(token), 2 * size)
            self.assertEqual(len(token), len(secrets.token_hex(size)))
            int(token, 16)
        self.assertNotEqual(digests.token_hex(16), digests.token_hex(16))

    def test_the_built_in_hashes_are_used_where_python_has_them(self):
        code = ("import sys\n"
                "from agent_sentinel import digests\n"
                "print(digests.sha256.__module__, digests.blake2b.__module__, 'hashlib' in sys.modules)\n")
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                              cwd=str(ROOT), env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(done.returncode, 0, done.stderr)
        sha_module, blake_module, loaded = done.stdout.split()
        if sha_module == "_hashlib":
            self.skipTest("this Python has no built-in SHA-256, so digests uses hashlib's")
        self.assertIn(sha_module, ("_sha2", "_sha256"))
        self.assertEqual((blake_module, loaded), ("_blake2", "False"))


if __name__ == "__main__":
    unittest.main()
