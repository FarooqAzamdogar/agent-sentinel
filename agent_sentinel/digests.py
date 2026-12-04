"""SHA-256, BLAKE2b, HMAC-SHA-256 and random hex for the code a hook call runs, without `hashlib`.

Claude Code starts the hook anew for every event. Importing `hashlib`
loads `_hashlib`, Python's binding to OpenSSL, which takes 10 to 20 ms on
its own; `hmac` and `secrets` import `hashlib`. The hook needs only
SHA-256, keyed BLAKE2b, HMAC-SHA-256 and random hex, and CPython has the
first two built in, in small modules of its own: `_sha2` (3.12 and later)
or `_sha256` (3.10 and 3.11), and `_blake2`. `hashlib.blake2b` is
`_blake2.blake2b` itself, and the built-in SHA-256 gives the same digest as
OpenSSL's: tests/test_digests.py holds every function here equal to the
standard library's. A Python built without them (some builds for FIPS
mode leave them out) gets `hashlib`'s instead, which is slower to load and
gives the same digests.

HMAC is RFC 2104, as `hmac.py` writes it for a hash without OpenSSL; the
verifier of the audit log (audit_chain.ChainChecker) still checks with
`hmac` itself. `token_hex` is `secrets.token_hex`: bytes from
`os.urandom`, in hex.
"""

from __future__ import annotations

import os

try:
    from _sha2 import sha256  # CPython 3.12 and later
except ImportError:
    try:
        from _sha256 import sha256  # CPython 3.10 and 3.11
    except ImportError:
        from hashlib import sha256
try:
    from _blake2 import blake2b
except ImportError:
    from hashlib import blake2b

__all__ = ["blake2b", "hmac_sha256", "sha256", "token_hex"]

_BLOCK_BYTES = 64  # SHA-256's block size, which HMAC pads its key to
_INNER = bytes(byte ^ 0x36 for byte in range(256))
_OUTER = bytes(byte ^ 0x5C for byte in range(256))


def hmac_sha256(key: bytes, message: bytes) -> str:
    """The HMAC-SHA-256 of `message` with `key`, in hex: `hmac.new(key, message, hashlib.sha256).hexdigest()`."""
    if len(key) > _BLOCK_BYTES:
        key = sha256(key).digest()
    key = key.ljust(_BLOCK_BYTES, b"\0")
    inner = sha256(key.translate(_INNER))
    inner.update(message)
    outer = sha256(key.translate(_OUTER))
    outer.update(inner.digest())
    return outer.hexdigest()


def token_hex(nbytes: int) -> str:
    """`nbytes` random bytes from the operating system, in hex: `secrets.token_hex(nbytes)`."""
    return os.urandom(nbytes).hex()
