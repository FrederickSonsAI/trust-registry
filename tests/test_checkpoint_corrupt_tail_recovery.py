"""Regression tests for gap-scan 2026-08-04 (gap-registry-d7bf64e3), approved by Preacher via
Telegram card (q14-checkpoint-corrupt-tail): a corrupt LAST line in checkpoints.jsonl used to
discard every EARLIER valid, wallet-signed checkpoint too -- _load_last_checkpoint() only ever
looked at the final non-empty line. Falling back to "no known root" when a perfectly good
checkpoint exists a few lines back matters because _last_root=None makes boot-time rollback
detection (_verify_checkpoint_reconciles_with_chain) a no-op ("nothing published yet -- nothing
to reconcile against") -- a log rolled back AND had its last checkpoint line corrupted (by a
crash mid-write, or deliberately, to erase evidence) would boot clean with no quarantine.

These tests build TWO real, wallet-signed checkpoints via the actual checkpoint() path (so
root()'s signature + reconciliation checks are exercised for real, not bypassed), then corrupt
only the tail, and confirm root() now recovers the earlier one instead of returning None.
"""
from __future__ import annotations

import json

from test_log import _fake_record, _make_log, _wallet_keypair


def _checkpointer(sk):
    def real_sign_root(payload_bytes: bytes) -> str:
        return sk.sign(payload_bytes).hex()
    return real_sign_root


def test_corrupt_json_tail_line_recovers_earlier_valid_checkpoint(tmp_path):
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    sign_root = _checkpointer(sk)

    log_obj.append(_fake_record("a"))
    checkpoint1 = log_obj.checkpoint(sign_root, wallet_pubkey=pub_hex)
    assert log_obj.root() == checkpoint1

    # Simulate a checkpointer crash mid-write: a truncated/garbage JSON line appended after a
    # genuinely good checkpoint, rather than a full valid replacement.
    with log_obj.checkpoints_path.open("a", encoding="utf-8") as f:
        f.write('{"seq": 1, "head": "garbage-truncated-mid-wri\n')

    reloaded = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    assert reloaded.quarantined is False  # checkpoint corruption never quarantines the log
    assert reloaded.root() == checkpoint1  # the earlier valid checkpoint is recovered, not None


def test_bad_utf8_tail_line_recovers_earlier_valid_checkpoint(tmp_path):
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    sign_root = _checkpointer(sk)

    log_obj.append(_fake_record("a"))
    checkpoint1 = log_obj.checkpoint(sign_root, wallet_pubkey=pub_hex)

    with log_obj.checkpoints_path.open("ab") as f:
        f.write(b'{"seq": 1, "broken": "\xff\xfe not utf-8"}\n')

    reloaded = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    assert reloaded.quarantined is False
    assert reloaded.root() == checkpoint1


def test_multiple_corrupt_tail_lines_walk_back_to_the_valid_one(tmp_path):
    """Not just "one line back" -- an arbitrary run of bad tail lines (e.g. several failed
    checkpointer retries in a row) must not stop the walk-back from reaching the last genuinely
    good line, however many bad lines precede it."""
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    sign_root = _checkpointer(sk)

    log_obj.append(_fake_record("a"))
    checkpoint1 = log_obj.checkpoint(sign_root, wallet_pubkey=pub_hex)

    with log_obj.checkpoints_path.open("a", encoding="utf-8") as f:
        f.write("not json at all\n")
        f.write('{"seq": 1}\n')  # missing required keys
        f.write('{"seq": "nope", "head": "x", "ts": "x", "wallet_signature": "y", '
                 '"wallet_pubkey": "z"}\n')  # malformed seq type

    reloaded = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    assert reloaded.quarantined is False
    assert reloaded.root() == checkpoint1


def test_signature_invalid_tail_line_recovers_earlier_valid_checkpoint(tmp_path):
    """gap-registry-191378f0 (2026-08-05): a shape-valid line (right keys, right types) whose
    wallet_signature doesn't actually verify used to still win the walk-back -- _last_root got
    set to it, silently shadowing a perfectly good, genuinely-signed checkpoint one line back.
    Same "walk past one bad line to the real one" principle as the shape-corruption tests above,
    now extended to cover signature invalidity (not just malformed JSON/shape)."""
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    sign_root = _checkpointer(sk)

    log_obj.append(_fake_record("a"))
    checkpoint1 = log_obj.checkpoint(sign_root, wallet_pubkey=pub_hex)

    # Shape-valid (right keys, right types, right-LENGTH hex fields) but the signature doesn't
    # verify -- e.g. a bit-flip in storage, or a forged line from someone with mere file-write
    # access (a far lower bar than the wallet's private key).
    bogus_sig = "ab" * 64  # 64 bytes hex -- passes the length check, verifies against nothing
    bogus_pub = pub_hex  # claims the right key so it doesn't fail the cheap pre-check first
    with log_obj.checkpoints_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps({
            "seq": 1, "head": "0" * 64, "ts": "2026-08-05T00:00:00+00:00",
            "wallet_signature": bogus_sig, "wallet_pubkey": bogus_pub,
        }) + "\n")

    reloaded = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    assert reloaded.quarantined is False
    assert reloaded.root() == checkpoint1  # the earlier valid checkpoint is recovered, not None


def test_corrupt_tail_after_second_checkpoint_recovers_the_second_not_the_first(tmp_path):
    """Confirms the walk picks the NEWEST valid checkpoint, not just any valid one -- corrupting
    the tail after checkpoint2 must recover checkpoint2, not silently regress to checkpoint1."""
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    sign_root = _checkpointer(sk)

    log_obj.append(_fake_record("a"))
    checkpoint1 = log_obj.checkpoint(sign_root, wallet_pubkey=pub_hex)
    log_obj.append(_fake_record("b"))
    checkpoint2 = log_obj.checkpoint(sign_root, wallet_pubkey=pub_hex)
    assert checkpoint1 != checkpoint2

    with log_obj.checkpoints_path.open("a", encoding="utf-8") as f:
        f.write("garbage tail line\n")

    reloaded = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    assert reloaded.root() == checkpoint2
