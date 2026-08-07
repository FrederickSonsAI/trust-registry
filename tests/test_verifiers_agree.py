"""THE make-or-break gate (build brief's own words): canonical.py and
verify/verify_registry_record.py must agree byte-for-byte on canonicalization,
record id, and verify_record's outcome for every test vector. A silent divergence between these
two copies is exactly the failure mode this whole design exists to prevent (design doc SS4.1,
SS11 threat #5) -- if this test ever fails, treat it as a security-critical regression, not a
flaky test to retry.

The standalone verifier lives outside this package (verify/) and must have ZERO
imports from the rest of this repo, so it's loaded here by file path via importlib, never by
adding verify/ to sys.path and doing a normal import -- that would risk this test accidentally
proving two DIFFERENT files happen to agree because of a path-resolution mistake rather than
proving the actual shipped standalone file agrees with canonical.py.

ADAPTED FOR THIS PUBLIC REPO (2026-08-07): the production tree keeps the standalone verifier in
a sibling `fas-site/static/verify/` directory two levels up; this repo flattens that to a local
`verify/` directory one level up. Only the path constant below changed -- the test logic,
assertions, and vectors are byte-identical to what runs against the live service.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

import canonical

_STANDALONE_PATH = (
    Path(__file__).resolve().parents[1] / "verify" / "verify_registry_record.py"
)
_VECTORS_PATH = Path(__file__).resolve().parents[1] / "testvectors" / "vectors.json"


def _load_standalone():
    spec = importlib.util.spec_from_file_location("verify_registry_record_standalone", _STANDALONE_PATH)
    assert spec is not None and spec.loader is not None, f"could not load spec for {_STANDALONE_PATH}"
    module = importlib.util.module_from_spec(spec)
    # Register in sys.modules BEFORE exec so the module's own @dataclass (under
    # `from __future__ import annotations`) can resolve its module namespace —
    # otherwise dataclasses does sys.modules.get(cls.__module__).__dict__ on None.
    sys.modules["verify_registry_record_standalone"] = module
    spec.loader.exec_module(module)
    return module


def _load_or_build_vectors() -> list[dict]:
    if not _VECTORS_PATH.exists():
        # Idempotent-at-file-level generation (Fable convention): build once, leave the artifact
        # on disk for inspection/reuse by future runs rather than silently regenerating it every
        # single test session.
        sys.path.insert(0, str(_VECTORS_PATH.parent.parent))  # harmless repeat of conftest.py's insert
        from testvectors.gen_vectors import build_vectors, write_vectors

        write_vectors(build_vectors(), _VECTORS_PATH)
    return json.loads(_VECTORS_PATH.read_text(encoding="utf-8"))["vectors"]


@pytest.fixture(scope="module")
def standalone():
    return _load_standalone()


@pytest.fixture(scope="module")
def vectors() -> list[dict]:
    return _load_or_build_vectors()


def test_standalone_verifier_file_exists():
    assert _STANDALONE_PATH.is_file(), f"expected standalone verifier at {_STANDALONE_PATH}"


def test_vectors_file_has_all_four_v1_types(vectors):
    names = {v["name"] for v in vectors}
    assert names == {"identity", "attestation", "rotation", "revocation"}


def test_canonical_bytes_byte_identical(standalone, vectors):
    for v in vectors:
        record = v["record"]
        body_for_hash = {k: val for k, val in record.items() if k not in ("id", "proof")}
        ours = canonical.canonical_bytes(body_for_hash)
        theirs = standalone.canonical_bytes(body_for_hash)
        assert ours == theirs, f"canonical bytes diverge for vector {v['name']!r}"


def test_record_id_matches_across_implementations_and_stored_id(standalone, vectors):
    for v in vectors:
        record = v["record"]
        ours = canonical.record_id(record)
        theirs = standalone.record_id(record)
        assert ours == theirs == record["id"], f"record_id mismatch for vector {v['name']!r}"


def test_did_key_encoding_agrees(standalone, vectors):
    for v in vectors:
        pub_hex = v["record"]["proof"]["public_key"]
        assert canonical.did_key_from_pubkey_hex(pub_hex) == standalone.did_key_from_pubkey_hex(pub_hex)


def test_verify_record_agrees_and_passes(standalone, vectors):
    for v in vectors:
        record = v["record"]
        ours = canonical.verify_record(record)
        theirs = standalone.verify_record(record)
        assert ours.valid is True, f"our verify_record rejected should-be-valid vector {v['name']!r}: {ours.reasons}"
        assert theirs.valid is True, f"standalone verify_record rejected should-be-valid vector {v['name']!r}: {theirs.reasons}"
        assert ours.valid == theirs.valid
        assert ours.computed_id == theirs.computed_id == record["id"]


def test_verify_record_agrees_on_extra_proof_field(standalone, vectors):
    # Audit fix F8: proof is a closed key-set -- an extra unsigned field riding in proof.* must be
    # rejected by BOTH implementations identically, not just the top-level envelope's own
    # pre-existing closed-key check.
    for v in vectors:
        tampered = dict(v["record"])
        tampered["proof"] = dict(tampered["proof"])
        tampered["proof"]["extra_unsigned_field"] = "sneaky"
        ours = canonical.verify_record(tampered)
        theirs = standalone.verify_record(tampered)
        assert ours.valid is False, f"our verify_record accepted an extra proof field for {v['name']!r}"
        assert theirs.valid is False, f"standalone verify_record accepted an extra proof field for {v['name']!r}"


def test_verify_record_agrees_on_tampered_vectors(standalone, vectors):
    # Both implementations must reject the SAME tampered record the SAME way -- agreement on the
    # happy path alone isn't the whole guarantee; agreement on rejection matters just as much.
    for v in vectors:
        tampered = dict(v["record"])
        tampered["body"] = dict(tampered["body"])
        first_key = next(iter(tampered["body"]))
        tampered["body"][first_key] = "TAMPERED-FOR-TEST"
        ours = canonical.verify_record(tampered)
        theirs = standalone.verify_record(tampered)
        assert ours.valid is False, f"our verify_record accepted a tampered vector {v['name']!r}"
        assert theirs.valid is False, f"standalone verify_record accepted a tampered vector {v['name']!r}"


def test_verify_record_agrees_on_jcs_unsafe_bodies(standalone, vectors):
    # Audit fix N3: the assert_jcs_safe REJECT path (F1) must be exercised across BOTH twins, not
    # just the happy path — a future one-sided weakening of the JCS guard in only one file would
    # otherwise pass this suite, which is exactly the silent-verifier-divergence this test exists
    # to catch. Each of these bodies is JCS-unsafe (float/NaN/oversized-int/astral-plane key) and
    # both implementations must reject identically.
    for unsafe in ({"n": float("nan")}, {"n": 0.1}, {"n": 2 ** 53}, {"\U0001F600": "x"}):
        rec = dict(vectors[0]["record"])
        rec["body"] = {"statement": "t", "claim": unsafe, "refs": []}
        ours = canonical.verify_record(rec)
        theirs = standalone.verify_record(rec)
        assert ours.valid is False, f"our verify_record accepted JCS-unsafe body {unsafe!r}"
        assert theirs.valid is False, f"standalone verify_record accepted JCS-unsafe body {unsafe!r}"
        assert ours.valid == theirs.valid
