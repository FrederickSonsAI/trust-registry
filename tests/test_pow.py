"""Unit tests for registry/pow.py -- proof-of-work sybil tax (design doc SS7).

Uses small bit counts throughout (8-14) to keep the suite fast: 2**14 average sha256 attempts is
still milliseconds in CPython's C-accelerated hashlib, but the production DEFAULT_POW_BITS=20
(~2**20 average attempts) is deliberately NOT exercised here -- see pow.py's module docstring.
"""
from __future__ import annotations

import hashlib

import pytest

from pow import DEFAULT_POW_BITS, _leading_zero_bits, mine, verify_pow

_TEST_DID = "did:key:z6MkTestDidForPowUnitTests"


def test_mine_then_verify_pow_round_trip():
    nonce = mine(_TEST_DID, bits=10)
    assert verify_pow(_TEST_DID, nonce, bits=10) is True


def test_verify_pow_rejects_wrong_nonce():
    assert verify_pow(_TEST_DID, "clearly-not-a-mined-nonce", bits=10) is False


def test_verify_pow_fails_closed_on_malformed_input():
    assert verify_pow("", "somenonce", bits=10) is False
    assert verify_pow(_TEST_DID, "", bits=10) is False
    assert verify_pow(None, "somenonce", bits=10) is False  # type: ignore[arg-type]
    assert verify_pow(_TEST_DID, None, bits=10) is False  # type: ignore[arg-type]


def test_verify_pow_zero_bits_is_always_true():
    assert verify_pow(_TEST_DID, "anything", bits=0) is True


def test_mined_nonce_also_satisfies_every_lower_bit_threshold():
    # Monotonicity sanity check on _leading_zero_bits: a hash meeting N bits necessarily meets
    # every threshold below N too.
    nonce = mine(_TEST_DID, bits=12)
    digest = hashlib.sha256((_TEST_DID + nonce).encode("utf-8")).digest()
    actual_bits = _leading_zero_bits(digest)
    assert actual_bits >= 12
    for lower in range(0, actual_bits + 1):
        assert verify_pow(_TEST_DID, nonce, bits=lower) is True
    assert verify_pow(_TEST_DID, nonce, bits=actual_bits + 1) is False


def test_leading_zero_bits_known_values():
    assert _leading_zero_bits(bytes.fromhex("00000000")) == 32
    assert _leading_zero_bits(bytes.fromhex("ff000000")) == 0
    assert _leading_zero_bits(bytes.fromhex("00ff0000")) == 8
    assert _leading_zero_bits(bytes.fromhex("00000fff")) == 20  # 2 zero bytes (16) + 0x0f=0b00001111 (4 more)
    assert _leading_zero_bits(bytes.fromhex("0fffffff")) == 4   # 0x0f = 0b00001111 -> 4 leading zero bits


def test_mine_raises_when_max_attempts_exhausted():
    # bits=256 is unsatisfiable in any realistic number of attempts; a tiny max_attempts must
    # fail loudly rather than silently returning a nonce that doesn't actually meet the bar.
    with pytest.raises(RuntimeError):
        mine(_TEST_DID, bits=256, max_attempts=10)


def test_default_pow_bits_is_20():
    # SS7's documented default; a regression here silently weakens the sybil tax for every new
    # identity registration.
    assert DEFAULT_POW_BITS == 20
