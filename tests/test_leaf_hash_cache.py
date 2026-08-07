"""Regression tests for RegistryLog's leaf-hash cache (task follow-up to gap-registry-88838742).

WHY THIS EXISTS: _leaves() used to re-leaf-hash EVERY entry in the log from scratch on every
single call -- and it's called on every tree_head()/inclusion_proof()/consistency_proof() request,
i.e. on every proof-serving HTTP request -- making that half of the work O(seq_len) per request
instead of O(1) amortized. Fixed by maintaining _leaf_hash_cache incrementally, mirroring the
existing _links_by_id/_issuer_counts pattern exactly. These tests pin BOTH correctness (the cache
must always equal what a from-scratch recompute would give) and the actual performance claim
(merkle.leaf_hash must not be called more than once per entry, no matter how many times _leaves()
is called).

Run: python3 -m pytest tests/test_leaf_hash_cache.py -q
"""
from __future__ import annotations

import merkle
from log import RegistryLog

from test_log import _fake_record, _make_log  # noqa: E402


def _recompute_leaves_from_scratch(log_obj: RegistryLog) -> list[bytes]:
    """Independent from-scratch recompute, bypassing the cache entirely, as a ground truth."""
    return [merkle.leaf_hash(log_obj._leaf_bytes(link)) for link in log_obj._links]


def test_leaves_matches_from_scratch_recompute_after_several_appends(tmp_path):
    log_obj = _make_log(tmp_path)
    for i in range(7):
        log_obj.append(_fake_record(f"r{i}"))
    assert log_obj._leaves() == _recompute_leaves_from_scratch(log_obj)


def test_leaf_hash_is_called_once_per_entry_not_once_per_leaves_call(tmp_path, monkeypatch):
    log_obj = _make_log(tmp_path)
    calls = {"n": 0}
    real_leaf_hash = merkle.leaf_hash

    def counting_leaf_hash(data: bytes) -> bytes:
        calls["n"] += 1
        return real_leaf_hash(data)

    monkeypatch.setattr(merkle, "leaf_hash", counting_leaf_hash)

    for i in range(5):
        log_obj.append(_fake_record(f"r{i}"))

    # The actual regression: calling _leaves() (directly, or via tree_head/inclusion_proof/
    # consistency_proof) repeatedly must NOT re-hash anything already hashed once, whether that
    # hashing happened eagerly at append() time or lazily on the first _leaves() call.
    for _ in range(10):
        log_obj._leaves()
        log_obj.tree_head()
    log_obj.inclusion_proof(2, 5)
    log_obj.consistency_proof(3, 5)
    assert calls["n"] == 5, (
        f"expected leaf_hash called exactly 5 times total (once per entry), got {calls['n']} -- "
        f"_leaves() is re-hashing on repeated calls instead of using the cache"
    )


def test_cache_survives_reload_from_disk(tmp_path):
    log_obj = _make_log(tmp_path)
    for i in range(6):
        log_obj.append(_fake_record(f"r{i}"))
    expected = _recompute_leaves_from_scratch(log_obj)

    # Fresh RegistryLog instance, same on-disk path -- exercises load()'s wholesale rebuild path,
    # not append()'s incremental path.
    reloaded = RegistryLog(tmp_path / "registry-log.jsonl", tmp_path / "checkpoints.jsonl")
    reloaded.load()
    assert reloaded._leaves() == expected
    assert reloaded._leaves() == _recompute_leaves_from_scratch(reloaded)


def test_cache_resets_cleanly_on_quarantine(tmp_path):
    log_obj = _make_log(tmp_path)
    for i in range(4):
        log_obj.append(_fake_record(f"r{i}"))
    log_obj._quarantine("test-induced quarantine")
    assert log_obj._leaves() == []
    assert log_obj.quarantined is True


def test_proofs_still_verify_correctly_after_many_appends(tmp_path):
    """End-to-end: the cache change must not alter what gets proven -- generate + verify an
    inclusion and a consistency proof against real cached leaves, same as pre-fix behavior."""
    log_obj = _make_log(tmp_path)
    for i in range(20):
        log_obj.append(_fake_record(f"r{i}"))

    root_20 = merkle.tree_head(log_obj._leaves(), 20)
    proof = log_obj.inclusion_proof(7, 20)
    proof_bytes = [bytes.fromhex(h) for h in proof]
    leaf = merkle.leaf_hash(log_obj._leaf_bytes(log_obj._links[7]))
    assert merkle.verify_inclusion_proof(leaf, 7, 20, proof_bytes, root_20)

    root_10 = merkle.tree_head(log_obj._leaves(), 10)
    cproof = log_obj.consistency_proof(10, 20)
    cproof_bytes = [bytes.fromhex(h) for h in cproof]
    assert merkle.verify_consistency_proof(10, 20, cproof_bytes, root_10, root_20)


def test_inclusion_proof_for_record_reuses_the_cache_instead_of_rehashing(tmp_path, monkeypatch):
    """gap-registry-b1e43bbf: inclusion_proof_for_record() called merkle.leaf_hash() directly
    instead of reading from _leaf_hash_cache -- mathematically identical result, just an
    unnecessary re-hash on every such request. Same call-count proof pattern as the sibling test
    above."""
    log_obj = _make_log(tmp_path)
    ids = []
    for i in range(6):
        r = log_obj.append(_fake_record(f"r{i}"))
        ids.append(r["id"])

    calls = {"n": 0}
    real_leaf_hash = merkle.leaf_hash

    def counting_leaf_hash(data: bytes) -> bytes:
        calls["n"] += 1
        return real_leaf_hash(data)

    monkeypatch.setattr(merkle, "leaf_hash", counting_leaf_hash)

    result = log_obj.inclusion_proof_for_record(ids[3])
    assert result is not None
    assert result["leaf_hash"] == log_obj._leaves()[3].hex()
    assert calls["n"] == 0, (
        f"expected 0 leaf_hash() calls (cache already has every leaf), got {calls['n']} -- "
        f"inclusion_proof_for_record() is re-hashing instead of reusing _leaf_hash_cache"
    )
