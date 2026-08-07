"""Proof-of-work sybil tax for identity registration (design doc SS7).

`sha256(did + nonce)` must have >= `bits` leading ZERO BITS. Trivial for one honest registration
(sub-second even at the production default of 20 bits: ~2**20 average sha256 calls, milliseconds
in C-accelerated hashlib), expensive to do at flood scale -- "make the exploit self-taxing"
applied literally. Difficulty auto-ratcheting as the log approaches its size ceiling is an app.py
/ ops concern (this module just checks/produces a stamp at a given difficulty); not built in
Phase A.

Naming note: this module is imported elsewhere as `from pow import verify_pow, mine, ...` (never
`import pow`) so it doesn't shadow the builtin `pow()` function in the importing module's
namespace -- `pow.py` the module and `pow()` the builtin coexist fine as long as nothing binds the
bare name `pow` to this module.
"""
from __future__ import annotations

import hashlib

DEFAULT_POW_BITS = 20  # design doc SS7 default; ~2**20 average sha256 attempts at one honest reg
_DEFAULT_MAX_ATTEMPTS = 100_000_000  # generous ceiling so mine() fails loudly instead of hanging forever


def _leading_zero_bits(digest: bytes) -> int:
    """Count leading zero BITS (not nibbles) across a byte string -- needed because `bits` is not
    always a multiple of 4 (default 20 = 2 full zero bytes + 4 more zero bits into the 3rd byte)."""
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
            continue
        count += 8 - byte.bit_length()  # e.g. byte=0b00000001 -> bit_length=1 -> 7 leading zeros
        break
    return count


def verify_pow(did: str, nonce: str, bits: int = DEFAULT_POW_BITS) -> bool:
    """Fail-closed: any malformed input (wrong types, empty nonce) is simply `not enough work`,
    never an exception the caller has to remember to catch."""
    if not isinstance(did, str) or not did or not isinstance(nonce, str) or not nonce:
        return False
    if bits <= 0:
        return True
    digest = hashlib.sha256((did + nonce).encode("utf-8")).digest()
    return _leading_zero_bits(digest) >= bits


def mine(did: str, bits: int = DEFAULT_POW_BITS, max_attempts: int = _DEFAULT_MAX_ATTEMPTS) -> str:
    """Find a nonce satisfying verify_pow(did, nonce, bits). Test/seeding helper only -- a real
    issuer mines client-side; the registry never mines on anyone's behalf. Nonce stream is a
    plain hex counter (deterministic, no wasted entropy) -- cryptographic unpredictability of the
    nonce isn't a requirement here, only that the resulting hash meets the difficulty bar."""
    attempt = 0
    while attempt < max_attempts:
        nonce = format(attempt, "x")
        digest = hashlib.sha256((did + nonce).encode("utf-8")).digest()
        if _leading_zero_bits(digest) >= bits:
            return nonce
        attempt += 1
    raise RuntimeError(f"mine(): exceeded max_attempts={max_attempts} without meeting bits={bits}")
