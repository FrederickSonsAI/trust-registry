"""JCS canonicalization + did:key + offline signature verification (Trust Registry v1, Phase A).

Pipeline position: the foundation every other module in this tree depends on — log.py hashes
entries with the same canonical_bytes(), app.py runs verify_record() on every POST before it's
allowed anywhere near the log. This file's twin is
fas-site/static/verify/verify_registry_record.py, which INTENTIONALLY duplicates every function
below (zero imports from this package) so a third party can verify a record without installing or
trusting anything of ours — the exact pattern already shipped for Fifty50
(attribution_signing.py <-> verify_attribution_signature.py). If you change canonicalization here,
change it there too, byte for byte; registry/testvectors/vectors.json + the tests in
registry/tests/test_verifiers_agree.py are what catch a silent divergence.

Ground-truthed against TRUST-REGISTRY-DESIGN-v1.md SS2-SS4 and
fifty50/core/attribution_signing.py (the exact json.dumps line + canonical_occurred_at()).

Non-obvious constraint: sort_keys+separators+ensure_ascii=False is only a conformant RFC 8785 JCS
serializer for the JCS-safe subset of JSON -- no float/NaN/Infinity, integers within
+/-(2**53-1), and dict keys that are strings with no astral-plane (>= U+10000) code points.
assert_jcs_safe() below enforces exactly that subset at the top of canonical_bytes(), so this
module no longer merely canonicalizes whatever JSON-safe dict it's handed and hopes the caller
upheld the assumption -- it fails closed on anything outside the provably-conformant subset.
(2026-07 audit finding: nothing previously enforced this here or in app.py's parse path, so a
float/oversized-int/astral-key record would silently canonicalize -- and hash, and sign -- with
plain json.dumps's behavior rather than real JCS's, a divergence a strict JCS implementation would
either reject outright or serialize differently. Fixed by this module now refusing the input
outright rather than producing bytes that only LOOK canonical.)
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# --- JCS-safe subset guard (audit fix F1) -----------------------------------------------------
#
# RFC 8785 SS3.2.1's numeric rule (JSON numbers must round-trip through an IEEE-754 double the way
# every other conformant implementation would) has no clean answer for float/NaN/Infinity and no
# safe answer for integers a double can't represent exactly -- the universal fix (used by every
# "JCS-safe subset" profile, not invented here) is to forbid floats outright and cap integers to
# +/-(2**53-1), the largest magnitude a double represents exactly. Object keys get a second,
# narrower rule: json.dumps(sort_keys=True) sorts dict keys by Python str comparison, which orders
# by Unicode CODE POINT; RFC 8785 SS3.2.3 requires object members sorted by their UTF-16 CODE UNIT
# sequence. The two orderings agree for keys made only of Basic-Multilingual-Plane characters
# (code point < 0x10000) but can disagree once a key contains an astral character (encoded as a
# UTF-16 surrogate pair, whose high half sorts differently by code-unit vs. by the astral
# character's full code point) -- forbidding astral-plane key characters sidesteps having to
# implement a second, UTF-16-code-unit-based comparator just for this one edge case.
_JCS_MAX_INT = (2**53) - 1   # largest integer magnitude an IEEE-754 double represents exactly
_JCS_MIN_INT = -((2**53) - 1)
_ASTRAL_PLANE_START = 0x10000  # first code point requiring a UTF-16 surrogate pair


def assert_jcs_safe(obj: Any) -> None:
    """Recursively raise ValueError if `obj` contains anything outside the subset of JSON this
    module's canonical_bytes() can serialize as provably-conformant RFC 8785 JCS: str, bool, None,
    int within +/-(2**53-1), list, or dict with string keys containing no astral-plane code point.
    Floats (including NaN/Infinity/-Infinity, which are all Python `float` regardless of value) are
    rejected outright; bool is allowed despite being an int subclass (checked before the int
    branch below, or it would silently fall into the int-range check instead).

    MUST be called at the top of canonical_bytes() in BOTH this file and its standalone twin
    fas-site/static/verify/verify_registry_record.py -- identical code, copied byte for byte (see
    module docstring's twin-file discipline) -- so every canonicalization/verify path in both
    implementations enforces the identical subset. A guard that only one twin ran would itself be
    exactly the kind of silent verifier divergence this whole file exists to prevent.
    """
    if isinstance(obj, bool):
        return
    if isinstance(obj, float):
        raise ValueError(f"JCS-unsafe: float value {obj!r} (float/NaN/Infinity have no JCS representation)")
    if isinstance(obj, int):
        if not (_JCS_MIN_INT <= obj <= _JCS_MAX_INT):
            raise ValueError(f"JCS-unsafe: integer {obj!r} exceeds +/-(2**53-1)")
        return
    if obj is None or isinstance(obj, str):
        return
    if isinstance(obj, list):
        for item in obj:
            assert_jcs_safe(item)
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise ValueError(f"JCS-unsafe: dict key {key!r} is not a string")
            if any(ord(ch) >= _ASTRAL_PLANE_START for ch in key):
                raise ValueError(f"JCS-unsafe: dict key {key!r} contains an astral-plane (>= U+10000) code point")
            assert_jcs_safe(value)
        return
    raise ValueError(f"JCS-unsafe: value of type {type(obj).__name__} is not JSON-safe: {obj!r}")


# --- Canonicalization -------------------------------------------------------------------------

# THE line. NOT byte-identical to fifty50/core/attribution_signing.py:canonical_result_bytes() on
# non-ASCII input -- Fifty50's version omits ensure_ascii=False (verified 2026-07: it's a bare
# json.dumps(sort_keys=True, separators=(",",":"))), so IT \uXXXX-escapes non-ASCII while this line
# emits literal UTF-8 bytes for the same string. That divergence is intentional and unavoidable:
# ensure_ascii=False is what RFC 8785 JCS actually requires (the shortest valid UTF-8 encoding of a
# string, not a JSON-standard-but-non-JCS \uXXXX escape), so THIS line is the conformant one and
# Fifty50's is not JCS. The byte-identical pairing that matters for THIS file is with its own twin,
# fas-site/static/verify/verify_registry_record.py (see module docstring). Do not "improve" this
# line -- any change here silently breaks every previously-issued signature's verifiability. And it
# is only a conformant JCS serializer for input that has passed assert_jcs_safe() (above) first --
# that's why the call below is not optional.
def canonical_bytes(obj: Any) -> bytes:
    assert_jcs_safe(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def parse_iso_utc(value: Any) -> datetime:
    """Inverse-ish of canonical_occurred_at: str or datetime -> aware UTC datetime. Used for
    issued_at skew checks (SS7); factored out of canonical_occurred_at so callers that need the
    datetime (not just the reformatted string) don't reimplement the Z-suffix dance."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        s = value.strip()
        s = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(s)
    else:
        raise TypeError(f"value must be datetime or ISO str, got {type(value)!r}")
    return _as_utc(dt)


def canonical_occurred_at(value: Any) -> str:  # fixed ISO-8601 UTC micros + 'Z' (estate format)
    dt = parse_iso_utc(value)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}Z"


# --- Record envelope ---------------------------------------------------------------------------

SIGNED_OVER = "fas-registry-record/v1"
REQUIRED_TOP_KEYS = frozenset({"fas_registry", "type", "id", "issuer", "subject", "issued_at", "body", "proof"})
REQUIRED_PROOF_KEYS = frozenset({"algo", "signed_over", "public_key", "signature"})
RECORD_TYPES = frozenset({"identity", "attestation", "receipt", "rotation", "revocation"})


def record_id(record: dict) -> str:
    """sha256(JCS(record minus 'id','proof')), hex. Pure function of content — id and the ed25519
    signature both commit to these identical canonical bytes (design doc SS2.1); there is no
    circularity because neither 'id' nor 'proof' feeds this hash."""
    body_for_hash = {k: v for k, v in record.items() if k not in ("id", "proof")}
    return hashlib.sha256(canonical_bytes(body_for_hash)).hexdigest()


# --- did:key (ed25519, multicodec 0xed01, base58btc, 'z' multibase prefix) ---------------------

# multicodec varint(0xed) == bytes(0xED, 0x01) -- the fixed 2-byte tag that makes every ed25519
# did:key start "z6Mk...". Hardcoded per the did:key spec (W3C CCG) rather than pulling in a
# multicodec library for one constant.
ED25519_MULTICODEC_PREFIX = bytes((0xED, 0x01))
DID_KEY_PREFIX = "did:key:z"

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"  # base58btc, no 0/O/I/l
_B58_INDEX = {ch: i for i, ch in enumerate(_B58_ALPHABET)}


def b58encode(data: bytes) -> str:
    """Plain base58btc (NOT base58check — no checksum; did:key doesn't use one). Hand-rolled,
    stdlib-only, because the standalone verifier may run nowhere near a package index and must
    stay dependency-free beyond `cryptography`."""
    n_pad = len(data) - len(data.lstrip(b"\x00"))
    num = int.from_bytes(data, "big")
    out = []
    while num:
        num, rem = divmod(num, 58)
        out.append(_B58_ALPHABET[rem])
    out.reverse()
    return ("1" * n_pad) + "".join(out)


def b58decode(s: str) -> bytes:
    if not s:
        return b""
    n_pad = len(s) - len(s.lstrip("1"))
    num = 0
    for ch in s:
        if ch not in _B58_INDEX:
            raise ValueError(f"invalid base58btc character: {ch!r}")
        num = num * 58 + _B58_INDEX[ch]
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return (b"\x00" * n_pad) + body


def did_key_from_pubkey_hex(pubkey_hex: str) -> str:
    try:
        raw = bytes.fromhex(pubkey_hex)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"public_key is not valid hex: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"ed25519 public key must be 32 raw bytes, got {len(raw)}")
    return DID_KEY_PREFIX + b58encode(ED25519_MULTICODEC_PREFIX + raw)


def pubkey_hex_from_did_key(did: str) -> str:
    if not did.startswith(DID_KEY_PREFIX):
        raise ValueError(f"not an ed25519 did:key (expected prefix {DID_KEY_PREFIX!r}): {did!r}")
    payload = b58decode(did[len(DID_KEY_PREFIX):])
    if payload[:2] != ED25519_MULTICODEC_PREFIX or len(payload) != 34:
        raise ValueError("did:key does not decode to a 2-byte 0xed01 prefix + 32-byte ed25519 key")
    return payload[2:].hex()


# --- Offline-verify algorithm (design doc SS4.3) ------------------------------------------------

@dataclass(frozen=True)
class VerifyOutcome:
    valid: bool
    computed_id: str | None       # populated even on failure where possible, for debugging
    reasons: tuple[str, ...]      # empty iff valid


def verify_record(record: Any) -> VerifyOutcome:
    """Pure crypto+envelope check per SS4.3 — id/signature/issuer binding ONLY. Deliberately does
    NOT enforce abuse-gate policy (size caps, PoW, rate limits, statement/label length, issued_at
    skew) — those are app.py's job (SS7), layered on top so this function stays the one thing that
    must agree byte-for-byte with the standalone verifier, with no policy churn touching it later.

    Order matters and mirrors the design doc pseudocode exactly: id match, THEN signature, THEN
    issuer==did:key(pubkey) — each step is cheap-to-expensive so a malformed/mismatched id never
    reaches the actual ed25519 verify call.
    """
    if not isinstance(record, dict):
        return VerifyOutcome(False, None, ("record is not a JSON object",))

    # Closed envelope: reject unknown top-level keys rather than silently signing/hashing them.
    # (Design doc calls the envelope "fixed"; treating it as closed avoids any future ambiguity
    # about whether an extra key is meaningful content or an attacker-injected decoy field.)
    extra = set(record.keys()) - REQUIRED_TOP_KEYS
    missing = REQUIRED_TOP_KEYS - record.keys()
    if missing or extra:
        reasons = []
        if missing:
            reasons.append(f"missing required field(s): {sorted(missing)}")
        if extra:
            reasons.append(f"unexpected top-level field(s): {sorted(extra)}")
        return VerifyOutcome(False, None, tuple(reasons))

    if record.get("fas_registry") != "v1":
        return VerifyOutcome(False, None, (f"unsupported fas_registry version: {record.get('fas_registry')!r}",))
    if record.get("type") not in RECORD_TYPES:
        return VerifyOutcome(False, None, (f"unknown record type: {record.get('type')!r}",))

    proof = record.get("proof")
    if not isinstance(proof, dict):
        return VerifyOutcome(False, None, ("proof must be an object",))
    # Closed key-set (audit fix F8): previously only MISSING required keys were checked, never
    # extra ones -- so arbitrary unsigned data could ride in proof.* (e.g. proof.note="trust me")
    # and be stored/served forever next to a record that reports as "verified", since proof is
    # stripped before hashing and nothing else ever looks at its keys. Closing the set here mirrors
    # the top-level envelope's own closed-key check above (missing/extra handled together).
    missing_proof = REQUIRED_PROOF_KEYS - proof.keys()
    extra_proof = proof.keys() - REQUIRED_PROOF_KEYS
    if missing_proof or extra_proof:
        proof_reasons = []
        if missing_proof:
            proof_reasons.append(f"missing proof field(s): {sorted(missing_proof)}")
        if extra_proof:
            proof_reasons.append(f"unexpected proof field(s): {sorted(extra_proof)}")
        return VerifyOutcome(False, None, tuple(proof_reasons))

    # Pin algo/signed_over rather than trusting them: neither lives inside the signed bytes
    # (proof is stripped before hashing, same as Fifty50's SIGNED_OVER label), so checking them
    # buys no cryptographic domain separation by itself — that instead comes from the envelope's
    # fixed, closed key-set (SS above) differing from every other scheme's signed shape. We still
    # pin them defensively: an unrecognized algo means we don't actually know how to verify it, so
    # refusing beats silently no-op'ing a check (algorithm-confusion, fail-closed).
    if proof.get("algo") != "ed25519":
        return VerifyOutcome(False, None, (f"unsupported proof.algo: {proof.get('algo')!r}",))
    if proof.get("signed_over") != SIGNED_OVER:
        return VerifyOutcome(False, None, (f"unexpected proof.signed_over: {proof.get('signed_over')!r}",))

    body_for_hash = {k: v for k, v in record.items() if k not in ("id", "proof")}
    try:
        canonical_body = canonical_bytes(body_for_hash)
    except (TypeError, ValueError) as exc:
        return VerifyOutcome(False, None, (f"record is not JSON-canonicalizable: {exc}",))
    computed_id = hashlib.sha256(canonical_body).hexdigest()

    if record.get("id") != computed_id:
        return VerifyOutcome(False, computed_id, ("id does not match sha256(JCS(record minus id/proof))",))

    pub_hex = proof.get("public_key")
    sig_hex = proof.get("signature")
    if not isinstance(pub_hex, str) or not isinstance(sig_hex, str):
        return VerifyOutcome(False, computed_id, ("proof.public_key / proof.signature must be hex strings",))
    try:
        pub_raw = bytes.fromhex(pub_hex)
        sig_raw = bytes.fromhex(sig_hex)
    except ValueError:
        return VerifyOutcome(False, computed_id, ("proof.public_key / proof.signature are not valid hex",))
    if len(pub_raw) != 32:
        return VerifyOutcome(False, computed_id, (f"proof.public_key must be 32 raw bytes, got {len(pub_raw)}",))
    if len(sig_raw) != 64:
        return VerifyOutcome(False, computed_id, (f"proof.signature must be 64 raw bytes, got {len(sig_raw)}",))

    try:
        public_key = Ed25519PublicKey.from_public_bytes(pub_raw)
        # "verify_strict" per the design doc's Sentinel-parity language (sig.rs uses
        # ed25519-dalek's verify_strict). cryptography's Ed25519PublicKey.verify() is backed by
        # OpenSSL, which enforces RFC 8032 canonical decoding (rejects S >= L, the classic
        # signature-malleability vector) -- there is no separate "strict" flag to opt into, this
        # is the only verify path the library exposes.
        #
        # F4 GATE CLEARED (2026-07-10): this OpenSSL path is now vector-confirmed to match
        # ed25519-dalek verify_strict on the adversarial sets -- tests/test_ed25519_wycheproof.py
        # runs the Wycheproof ed25519 suite (150 cases: rejects every SignatureMalleability S>=L,
        # matches all accept/reject expectations) AND the "Taming the many EdDSAs" speccheck cases
        # (canonical-S / small-order divergence probes). So the money-adjacent `receipt` record type
        # is CLEARED to ship: a receipt cannot verify here yet fail under Sentinel's dalek. If you
        # change this verify call, re-run that gate -- it is a HARD gate, not a flaky test.
        public_key.verify(sig_raw, canonical_body)
    except InvalidSignature:
        return VerifyOutcome(False, computed_id, ("signature does not verify",))
    except Exception as exc:  # malformed key bytes etc: fail closed, never raise out of verify_record
        return VerifyOutcome(False, computed_id, (f"signature verification error: {exc}",))

    try:
        expected_did = did_key_from_pubkey_hex(pub_hex)
    except ValueError as exc:
        return VerifyOutcome(False, computed_id, (f"cannot derive did:key from proof.public_key: {exc}",))
    if record.get("issuer") != expected_did:
        return VerifyOutcome(False, computed_id, ("record.issuer does not match did:key(proof.public_key)",))

    # NOTE (deliberately NOT implemented here): design doc SS4.3 pseudocode has a trailing
    # commented-out step -- "for issuers we vouch for: assert record.issuer is cross-signed by the
    # checkout wallet (via attestations.json)". That is the wallet-anchored trust-TIER check
    # (SS7), not a correctness requirement of a record's own signature, and this build's hard
    # constraints forbid touching the checkout wallet / attestations.json. Left to the caller
    # (app.py / a future trust_tier lookup) to layer on top if/when wired.

    return VerifyOutcome(True, computed_id, ())
