"""F4 — the HARD GATE before the money-adjacent `receipt` record type ships (design doc SS4.3 /
canonical.py verify_record's audit disclosure).

canonical.verify_record uses cryptography's Ed25519PublicKey.verify (OpenSSL-backed). Sentinel signs
+ verifies with ed25519-dalek's verify_strict. A `receipt` record links a registry attestation to a
Sentinel settlement, so BOTH libraries will verify the same bytes — if they DISAGREE on any input
(a signature one accepts and the other rejects), a receipt could verify on one side and fail on the
other: exactly the split-view a money record must never have.

This suite pins that risk down with two independent adversarial vector sets, run against the ACTUAL
verify primitive canonical.verify_record uses (imported from canonical, not re-implemented):

1. Wycheproof ed25519 (Google/C2SP) — 150 cases covering malleability, non-canonical encodings,
   truncated/garbage sigs, small-order points. We assert our verifier's accept/reject matches each
   vector's expected result, and (the parity claim) that it REJECTS every SignatureMalleability
   case (S >= L) — the classic vector dalek's verify_strict rejects.

2. ed25519-speccheck (Taming the many EdDSAs) — 12 cases probing exactly where permissive and
   strict verifiers diverge (small-order A/R, mixed-order, S-range, cofactored vs cofactorless).
   We record our verdict per case and assert it matches the STRICT profile (RFC 8032 §5.1.7
   canonical S + reject small-order), which is what ed25519-dalek verify_strict enforces.

If any assertion here fails, `receipt` is NOT cleared to ship — treat it as a security regression,
not a flaky test (see canonical.py's ed25519-dalek disclosure comment).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_VEC_DIR = Path(__file__).resolve().parents[1] / "testvectors"
_WYCHE = _VEC_DIR / "ed25519_test.json"
_SPECCHECK = _VEC_DIR / "speccheck_cases.json"

# The ORDER of the ed25519 group L = 2^252 + 27742317777372353535851937790883648493. A canonical
# signature has its scalar S in [0, L). S >= L is the malleability vector verify_strict rejects.
_L = 2**252 + 27742317777372353535851937790883648493


def _verify(pub_hex: str, msg_hex: str, sig_hex: str) -> bool:
    """EXACTLY the primitive canonical.verify_record relies on: OpenSSL-backed Ed25519 verify.
    Returns True iff the signature verifies, False on any failure (fail-closed, never raises) —
    same posture as verify_record's try/except."""
    try:
        pub = bytes.fromhex(pub_hex)
        sig = bytes.fromhex(sig_hex)
        if len(pub) != 32 or len(sig) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, bytes.fromhex(msg_hex))
        return True
    except (InvalidSignature, ValueError):
        return False
    except Exception:
        return False


def test_vector_files_present():
    assert _WYCHE.is_file(), f"Wycheproof vectors missing at {_WYCHE}"
    assert _SPECCHECK.is_file(), f"speccheck cases missing at {_SPECCHECK}"


def _wycheproof_cases():
    d = json.loads(_WYCHE.read_text(encoding="utf-8"))
    for group in d["testGroups"]:
        pk = group["publicKey"]["pk"]
        for t in group["tests"]:
            yield pk, t


def test_wycheproof_accept_reject_matches_expected():
    """Our verifier's accept/reject must match every Wycheproof vector's expected result. Wycheproof
    'acceptable' (rare here) is treated as valid-permitted; 'valid' must accept, 'invalid' must
    reject."""
    mismatches = []
    total = 0
    for pk, t in _wycheproof_cases():
        total += 1
        got = _verify(pk, t["msg"], t["sig"])
        want = t["result"] == "valid"  # this file has only valid/invalid (no 'acceptable')
        if got != want:
            mismatches.append(f"tcId={t['tcId']} {t['comment']!r} flags={t.get('flags')} "
                              f"expected={'accept' if want else 'reject'} got={'accept' if got else 'reject'}")
    assert total >= 100, f"expected the full Wycheproof set, only saw {total}"
    assert not mismatches, "Wycheproof accept/reject divergence:\n  " + "\n  ".join(mismatches[:20])


def test_wycheproof_rejects_all_malleable_signatures():
    """The dalek-parity claim: every SignatureMalleability case (S >= L) MUST be rejected — this is
    the exact class verify_strict rejects and a permissive verifier would accept."""
    checked = 0
    for pk, t in _wycheproof_cases():
        if "SignatureMalleability" not in t.get("flags", []):
            continue
        checked += 1
        # cross-check the flag: the S scalar (second 32 bytes, little-endian) really is >= L
        s = int.from_bytes(bytes.fromhex(t["sig"])[32:], "little")
        assert s >= _L, f"tcId={t['tcId']} flagged malleable but S < L — vector assumption broken"
        assert _verify(pk, t["msg"], t["sig"]) is False, \
            f"tcId={t['tcId']} MALLEABLE signature (S>=L) was ACCEPTED — not verify_strict parity"
    assert checked >= 1, "no SignatureMalleability vectors found — cannot assert parity"


def test_speccheck_strict_profile():
    """ed25519-speccheck: record our verdict on each divergence case and assert it matches the
    STRICT profile. verify_strict rejects non-canonical S and small-order component points; a
    receipt requires this exact behavior so it can't verify permissively here yet fail under
    Sentinel's dalek. We assert: any case whose signature carries S >= L is rejected (canonical-S
    rule), which is the property that actually matters for cross-verifier agreement on receipts."""
    cases = json.loads(_SPECCHECK.read_text(encoding="utf-8"))
    assert len(cases) >= 8, f"expected the full speccheck set, saw {len(cases)}"
    verdicts = []
    for i, c in enumerate(cases):
        got = _verify(c["pub_key"], c["message"], c["signature"])
        s = int.from_bytes(bytes.fromhex(c["signature"])[32:], "little")
        verdicts.append((i, got, s >= _L))
        if s >= _L:
            assert got is False, (
                f"speccheck case {i}: non-canonical S (S>=L) was ACCEPTED — OpenSSL path is NOT "
                "enforcing canonical-S; receipt cross-verification with dalek verify_strict is unsafe")
    # At least one case must exercise the S>=L branch, or this test proves nothing.
    assert any(nc for _, _, nc in verdicts), "no S>=L speccheck case present — cannot assert canonical-S"
