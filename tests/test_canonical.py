"""Unit tests for registry/canonical.py: JCS bytes, base58/did:key, verify_record.

Byte-exact cross-implementation agreement with the standalone verifier is a SEPARATE test
(test_verifiers_agree.py) -- this file exercises canonical.py's behavior in isolation using
freshly-generated (non-deterministic) keys, since exact byte reproducibility isn't the point here.
"""
from __future__ import annotations

import copy
import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import canonical


# --- canonical_bytes / JCS -----------------------------------------------------------------------


def test_canonical_bytes_sorts_keys_and_strips_whitespace():
    obj = {"b": 1, "a": "two", "c": [3, 2, 1]}
    out = canonical.canonical_bytes(obj)
    assert out == b'{"a":"two","b":1,"c":[3,2,1]}'


def test_canonical_bytes_is_utf8_not_escaped_ascii():
    # ensure_ascii=False: non-ASCII stays as literal UTF-8 bytes, not \uXXXX escapes -- matters
    # because a \uXXXX-escaping serializer would produce DIFFERENT bytes for the same string,
    # breaking byte-for-byte parity with any implementation that doesn't escape.
    out = canonical.canonical_bytes({"label": "café"})
    assert "\\u" not in out.decode("utf-8")
    assert "café".encode("utf-8") in out


def test_canonical_bytes_matches_fifty50_idiom_shape():
    # Same one-liner idiom as fifty50/core/attribution_signing.py:canonical_result_bytes() --
    # sort_keys + tight separators + no ensure_ascii escaping. Spot-check against a hand-built
    # expectation using stdlib json directly, independent of canonical.py's own code path.
    import json as _json
    obj = {"z": 1, "a": {"y": 2, "x": 1}}
    expected = _json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert canonical.canonical_bytes(obj) == expected


# --- timestamps -------------------------------------------------------------------------------


def test_canonical_occurred_at_formats_micros_and_z():
    from datetime import datetime, timezone
    dt = datetime(2026, 7, 10, 4, 22, 31, 500, tzinfo=timezone.utc)
    assert canonical.canonical_occurred_at(dt) == "2026-07-10T04:22:31.000500Z"


def test_canonical_occurred_at_idempotent_on_its_own_output():
    from datetime import datetime, timezone
    dt = datetime(2026, 7, 10, 4, 22, 31, 500, tzinfo=timezone.utc)
    once = canonical.canonical_occurred_at(dt)
    twice = canonical.canonical_occurred_at(once)
    assert once == twice


def test_parse_iso_utc_roundtrips_through_canonical_occurred_at():
    s = "2026-07-10T04:22:31.000500Z"
    dt = canonical.parse_iso_utc(s)
    assert canonical.canonical_occurred_at(dt) == s


# --- base58btc ----------------------------------------------------------------------------------


def test_b58encode_known_vector():
    # Canonical "hello world" base58 test vector, used across many independent base58
    # implementations -- an external check on the hand-rolled encoder, not just a round-trip.
    assert canonical.b58encode(b"hello world") == "StV1DL6CwTryKyV"


def test_b58decode_known_vector():
    assert canonical.b58decode("StV1DL6CwTryKyV") == b"hello world"


def test_b58_roundtrip_leading_zero_bytes():
    data = b"\x00\x00\x00abc"
    assert canonical.b58decode(canonical.b58encode(data)) == data


def test_b58decode_rejects_invalid_alphabet_char():
    with pytest.raises(ValueError):
        canonical.b58decode("0OIl")  # 0/O/I/l are explicitly excluded from base58btc


# --- did:key -----------------------------------------------------------------------------------


def test_did_key_roundtrip():
    private_key = Ed25519PrivateKey.generate()
    pub_hex = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()
    did = canonical.did_key_from_pubkey_hex(pub_hex)
    # "z" is the literal multibase marker (always prepended, never base58-derived) -- guaranteed
    # for every key. NOT asserting the well-known "z6Mk..." pattern here on purpose: that prefix
    # is a near-certainty (fixed 0xed01 multicodec bytes dominate the leading base58 digits) but
    # isn't a 100%-for-every-possible-32-byte-key mathematical guarantee, so pinning it against a
    # RANDOMLY generated key would be a tiny, real flakiness risk rather than a correctness bug.
    assert did.startswith("did:key:z")
    assert canonical.pubkey_hex_from_did_key(did) == pub_hex


def test_did_key_rejects_wrong_length_pubkey():
    with pytest.raises(ValueError):
        canonical.did_key_from_pubkey_hex("aa" * 31)  # 31 bytes, not 32


def test_pubkey_hex_from_did_key_rejects_non_did_key():
    with pytest.raises(ValueError):
        canonical.pubkey_hex_from_did_key("did:web:example.com")


def test_pubkey_hex_from_did_key_rejects_wrong_multicodec():
    # Same base58btc machinery, but a tampered multicodec prefix (0x00 0x00 instead of 0xed 0x01).
    forged = "did:key:z" + canonical.b58encode(b"\x00\x00" + b"\x01" * 32)
    with pytest.raises(ValueError):
        canonical.pubkey_hex_from_did_key(forged)


# --- verify_record -------------------------------------------------------------------------------


def _signed_attestation(**body_overrides) -> dict:
    private_key = Ed25519PrivateKey.generate()
    pub_hex = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()
    did = canonical.did_key_from_pubkey_hex(pub_hex)
    body = {"statement": "test", "claim": {"k": "v"}, "refs": []}
    body.update(body_overrides)
    envelope = {
        "fas_registry": "v1",
        "type": "attestation",
        "issuer": did,
        "subject": "did:key:zSomeoneElse",
        "issued_at": "2026-07-10T04:22:31.000000Z",
        "body": body,
    }
    body_bytes = canonical.canonical_bytes(envelope)
    signature = private_key.sign(body_bytes)
    record = dict(envelope)
    record["id"] = hashlib.sha256(body_bytes).hexdigest()
    record["proof"] = {
        "algo": "ed25519",
        "signed_over": canonical.SIGNED_OVER,
        "public_key": pub_hex,
        "signature": signature.hex(),
    }
    return record


def test_verify_record_accepts_well_formed_record():
    record = _signed_attestation()
    outcome = canonical.verify_record(record)
    assert outcome.valid is True
    assert outcome.computed_id == record["id"]
    assert outcome.reasons == ()


def test_verify_record_rejects_tampered_body():
    record = _signed_attestation()
    tampered = copy.deepcopy(record)
    tampered["body"]["statement"] = "tampered"
    outcome = canonical.verify_record(tampered)
    assert outcome.valid is False
    # id no longer matches the mutated content -- caught before signature verification even runs
    assert any("id does not match" in r for r in outcome.reasons)


def test_verify_record_rejects_bad_signature_with_id_recomputed_to_match():
    # Recompute id to match the tampered body (so the id check passes) but leave the OLD
    # signature in place -- isolates the signature check from the id check.
    record = _signed_attestation()
    tampered = copy.deepcopy(record)
    tampered["body"]["statement"] = "tampered"
    body_for_hash = {k: v for k, v in tampered.items() if k not in ("id", "proof")}
    tampered["id"] = hashlib.sha256(canonical.canonical_bytes(body_for_hash)).hexdigest()
    outcome = canonical.verify_record(tampered)
    assert outcome.valid is False
    assert any("signature does not verify" in r for r in outcome.reasons)


def test_verify_record_rejects_issuer_not_matching_signing_key():
    # The meaningful version of an "issuer mismatch" attack: sign HONESTLY with a real key (so
    # id and signature both check out fine) while LYING about whose DID the record is attributed
    # to. Only the explicit did_key_of(proof.public_key) == record.issuer check catches this --
    # nothing else in verify_record would, since the bytes really were signed by proof.public_key.
    signer = Ed25519PrivateKey.generate()
    signer_pub_hex = signer.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()
    envelope = {
        "fas_registry": "v1",
        "type": "attestation",
        "issuer": "did:key:zNotTheRealIssuerDid",  # NOT derived from signer_pub_hex
        "subject": "did:key:zSomeoneElse",
        "issued_at": "2026-07-10T04:22:31.000000Z",
        "body": {"statement": "test", "claim": {}, "refs": []},
    }
    body_bytes = canonical.canonical_bytes(envelope)
    signature = signer.sign(body_bytes)
    record = dict(envelope)
    record["id"] = hashlib.sha256(body_bytes).hexdigest()
    record["proof"] = {
        "algo": "ed25519",
        "signed_over": canonical.SIGNED_OVER,
        "public_key": signer_pub_hex,
        "signature": signature.hex(),
    }
    outcome = canonical.verify_record(record)
    assert outcome.valid is False
    assert any("issuer does not match did:key" in r for r in outcome.reasons)


def test_verify_record_rejects_missing_field():
    record = _signed_attestation()
    del record["subject"]
    outcome = canonical.verify_record(record)
    assert outcome.valid is False
    assert any("missing required field" in r for r in outcome.reasons)


def test_verify_record_rejects_unexpected_extra_field():
    record = _signed_attestation()
    record["extra_injected_field"] = "sneaky"
    outcome = canonical.verify_record(record)
    assert outcome.valid is False
    assert any("unexpected top-level field" in r for r in outcome.reasons)


def test_verify_record_rejects_unknown_type():
    record = _signed_attestation()
    record["type"] = "not-a-real-type"
    outcome = canonical.verify_record(record)
    assert outcome.valid is False
    assert any("unknown record type" in r for r in outcome.reasons)


def test_verify_record_rejects_wrong_algo():
    record = _signed_attestation()
    record["proof"]["algo"] = "secp256k1"
    outcome = canonical.verify_record(record)
    assert outcome.valid is False
    assert any("unsupported proof.algo" in r for r in outcome.reasons)


def test_verify_record_rejects_non_dict_input():
    outcome = canonical.verify_record(["not", "a", "dict"])
    assert outcome.valid is False


def test_verify_record_rejects_malformed_hex_signature():
    record = _signed_attestation()
    record["proof"]["signature"] = "not-hex!!"
    outcome = canonical.verify_record(record)
    assert outcome.valid is False


def test_verify_record_rejects_extra_proof_field():
    # Audit fix F8: proof was previously a closed set only for MISSING keys, never extra ones --
    # an attacker could ride arbitrary unsigned data in proof.* (it's stripped before hashing, so
    # it never breaks the id/signature checks) and have it stored/served forever next to a record
    # that reports as fully "verified".
    record = _signed_attestation()
    tampered = copy.deepcopy(record)
    tampered["proof"]["extra_unsigned_field"] = "sneaky"
    outcome = canonical.verify_record(tampered)
    assert outcome.valid is False
    assert any("unexpected proof field" in r for r in outcome.reasons)


def test_record_id_excludes_id_and_proof_keys():
    record = _signed_attestation()
    # Mutating proof/id must not change record_id's output (it's computed on everything else).
    a = canonical.record_id(record)
    mutated = copy.deepcopy(record)
    mutated["proof"]["signature"] = "00" * 64
    mutated["id"] = "ff" * 32
    b = canonical.record_id(mutated)
    assert a == b
