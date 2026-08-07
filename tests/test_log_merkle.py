"""Integration tests for log.py's Merkle-tree addition (tree_head/consistency_proof/
inclusion_proof, and checkpoint()'s tree_head/tree_signature fields) -- merkle.py's own
correctness is exhaustively covered by test_merkle.py; this file is specifically about the WIRING:
does RegistryLog compute the tree over the entries it actually holds, does checkpoint() persist and
sign it correctly, and -- the property that matters most for a live system -- does an
already-published, pre-this-feature checkpoint (no tree_head field at all) keep verifying exactly
as it always did.
"""
from __future__ import annotations

import json

import merkle
from test_log import _fake_record, _make_log, _wallet_keypair  # flat sibling import, matches this tree's non-package pytest layout (see conftest.py)


def _real_signer(sk):
    def sign_root(payload_bytes: bytes) -> str:
        return sk.sign(payload_bytes).hex()
    return sign_root


def test_tree_head_matches_direct_merkle_computation(tmp_path):
    log_obj = _make_log(tmp_path)
    for i in range(5):
        log_obj.append(_fake_record(f"r{i}"))
    leaves = [merkle.leaf_hash(log_obj._leaf_bytes(link)) for link in log_obj._links]
    assert log_obj.tree_head() == merkle.tree_head(leaves).hex()
    assert log_obj.tree_head(3) == merkle.tree_head(leaves, 3).hex()


def test_tree_head_of_empty_log_is_empty_mth():
    import hashlib
    # Constructed without appending anything -- RegistryLog.tree_head() on an empty log.
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        log_obj = _make_log(Path(d))
        assert log_obj.tree_head() == hashlib.sha256(b"").hexdigest()


def test_inclusion_proof_for_record_round_trips(tmp_path):
    log_obj = _make_log(tmp_path)
    ids = [log_obj.append(_fake_record(f"r{i}"))["id"] for i in range(6)]
    target = ids[2]
    proof = log_obj.inclusion_proof_for_record(target)
    assert proof is not None
    assert proof["seq"] == 2
    assert proof["tree_size"] == 6
    leaf = bytes.fromhex(proof["leaf_hash"])
    root = bytes.fromhex(log_obj.tree_head())
    proof_bytes = [bytes.fromhex(h) for h in proof["proof"]]
    assert merkle.verify_inclusion_proof(leaf, 2, 6, proof_bytes, root)


def test_inclusion_proof_for_unknown_record_is_none(tmp_path):
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("r0"))
    assert log_obj.inclusion_proof_for_record("0" * 64) is None


def test_inclusion_proof_for_record_beyond_tree_size_is_none(tmp_path):
    log_obj = _make_log(tmp_path)
    ids = [log_obj.append(_fake_record(f"r{i}"))["id"] for i in range(4)]
    # tree_size=2 predates entry index 3 -- can't prove inclusion in a tree that didn't contain it.
    assert log_obj.inclusion_proof_for_record(ids[3], tree_size=2) is None


def test_consistency_proof_between_two_real_checkpoints(tmp_path):
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    sign_root = _real_signer(sk)
    for i in range(3):
        log_obj.append(_fake_record(f"r{i}"))
    cp1 = log_obj.checkpoint(sign_root, wallet_pubkey=pub_hex)
    for i in range(3, 9):
        log_obj.append(_fake_record(f"r{i}"))
    cp2 = log_obj.checkpoint(sign_root, wallet_pubkey=pub_hex)

    proof = log_obj.consistency_proof(cp1["seq"], cp2["seq"])
    proof_bytes = [bytes.fromhex(h) for h in proof]
    assert merkle.verify_consistency_proof(
        cp1["seq"], cp2["seq"], proof_bytes,
        bytes.fromhex(cp1["tree_head"]), bytes.fromhex(cp2["tree_head"]),
    )


def test_checkpoint_persists_tree_head_and_signature(tmp_path):
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    log_obj.append(_fake_record("a"))
    result = log_obj.checkpoint(_real_signer(sk), wallet_pubkey=pub_hex)
    assert "tree_head" in result and "tree_signature" in result
    assert result["tree_head"] == log_obj.tree_head()
    # Persisted to disk, not just returned in-memory -- reload and re-check.
    on_disk = json.loads(log_obj.checkpoints_path.read_text().strip().splitlines()[-1])
    assert on_disk["tree_head"] == result["tree_head"]
    assert on_disk["tree_signature"] == result["tree_signature"]


def test_old_style_checkpoint_without_tree_head_still_verifies(tmp_path):
    """The critical backward-compatibility property: a checkpoint written by the OLD code (before
    this feature existed) has no tree_head/tree_signature fields at all. It must keep verifying
    exactly as it always did -- this is what makes the Merkle addition safe to deploy against an
    already-live log with already-published checkpoints."""
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    log_obj.append(_fake_record("a"))
    # Hand-construct an old-shape checkpoint (no tree_head/tree_signature) the way pre-upgrade
    # code would have, signing ONLY {seq,head,ts} -- exactly what the legacy wallet_signature covers.
    import canonical
    from datetime import datetime, timezone
    ts = canonical.canonical_occurred_at(datetime.now(timezone.utc))
    payload = {"seq": log_obj.seq_len, "head": log_obj.head, "ts": ts}
    sig = sk.sign(canonical.canonical_bytes(payload)).hex()
    old_checkpoint = {**payload, "wallet_signature": sig, "wallet_pubkey": pub_hex}
    log_obj._append_jsonl(log_obj.checkpoints_path, old_checkpoint)
    log_obj._last_root = old_checkpoint

    assert log_obj._checkpoint_signature_valid(old_checkpoint) is True
    ok, reason = log_obj._checkpoint_reconciles_with_chain(old_checkpoint)
    assert ok is True, reason
    assert log_obj.root() == old_checkpoint


def test_checkpoint_with_tampered_tree_head_is_rejected(tmp_path):
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    log_obj.append(_fake_record("a"))
    result = log_obj.checkpoint(_real_signer(sk), wallet_pubkey=pub_hex)
    tampered = dict(result)
    tampered["tree_head"] = "00" * 32  # wrong tree_head, signature no longer covers this value
    assert log_obj._checkpoint_signature_valid(tampered) is False


def test_checkpoint_with_tree_head_that_disagrees_with_replayed_chain_is_rejected(tmp_path):
    """A checkpoint whose tree_signature is cryptographically VALID (self-consistent) but whose
    claimed tree_head doesn't match what the log's own entries actually hash to -- e.g. a
    resigned-after-rollback checkpoint. _checkpoint_reconciles_with_chain must catch this even
    though _checkpoint_signature_valid alone would pass it (the signature really does match the
    claimed tree_head; the claim itself is just false)."""
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    log_obj.append(_fake_record("a"))
    log_obj.append(_fake_record("b"))
    result = log_obj.checkpoint(_real_signer(sk), wallet_pubkey=pub_hex)

    import canonical
    forged_tree_head = "11" * 32
    forged_payload = {"seq": result["seq"], "tree_head": forged_tree_head, "ts": result["ts"]}
    forged_sig = sk.sign(canonical.canonical_bytes(forged_payload)).hex()
    forged = {**result, "tree_head": forged_tree_head, "tree_signature": forged_sig}

    assert log_obj._checkpoint_signature_valid(forged) is True  # signature itself is genuine
    ok, reason = log_obj._checkpoint_reconciles_with_chain(forged)
    assert ok is False  # but it doesn't match the REAL replayed tree
    assert "tree_head" in (reason or "")
