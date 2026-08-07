"""Unit tests for registry/log.py -- append-only hash-chained log (design doc SS5).

Uses a minimal self-consistent fake record (correct `id`, garbage `proof`) throughout: log.py
never checks RECORD signatures (that's canonical.verify_record()/app.py's job upstream) -- its own
contract is purely about chain integrity and id-content consistency, so most tests here don't need
real ed25519 signing. test_canonical.py and test_verifiers_agree.py cover record-signature crypto.

Checkpoint tests are the exception (audit fixes F5/F10): checkpoint()/root() now verify a
CHECKPOINT's wallet_signature for real, so any test exercising a successful checkpoint() call
needs a real ed25519 keypair via _wallet_keypair() below -- the old "ab"*64 / "cd"*32 placeholder
pattern is no longer accepted by construction, which is the entire point of F10.

Audit fix F-B (2026-07-18): _checkpoint_signature_valid now pins to a specific expected pubkey
(production: the real checkout wallet's, via RegistryLog's wallet_pubkey_hex default) instead of
trusting whatever wallet_pubkey a checkpoint payload claims -- see log.py's module docstring
comment on CHECKOUT_WALLET_PUBKEY_HEX. So any test that needs a checkpoint to actually VERIFY must
now construct its RegistryLog(s) with `wallet_pubkey_hex=pub_hex` (the same synthetic key used to
sign), generated via _wallet_keypair() BEFORE constructing the log -- a log built with the default
(real) pin will never validate a checkpoint signed by a test's throwaway key, by design.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import canonical
from log import GENESIS, LogQuarantinedError, RegistryLog


def _wallet_keypair() -> tuple[Ed25519PrivateKey, str]:
    """A throwaway ed25519 keypair standing in for the checkout wallet -- log.py never reads a
    real seed (see module docstring's non-custodial boundary), so a freshly generated key is
    exactly as good as the real thing for exercising checkpoint()/root()'s signature verification."""
    sk = Ed25519PrivateKey.generate()
    pub_hex = sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()
    return sk, pub_hex


def _fake_record(seed: str) -> dict:
    envelope = {
        "fas_registry": "v1",
        "type": "attestation",
        "issuer": f"did:key:zFake{seed}",
        "subject": f"did:key:zSubject{seed}",
        "issued_at": "2026-07-10T04:22:31.000000Z",
        "body": {"statement": seed, "claim": {}, "refs": []},
    }
    record = dict(envelope)
    record["id"] = canonical.record_id(envelope)
    record["proof"] = {
        "algo": "ed25519",
        "signed_over": canonical.SIGNED_OVER,
        "public_key": "00" * 32,
        "signature": "00" * 64,
    }
    return record


def _make_log(tmp_path: Path, wallet_pubkey_hex: str | None = None) -> RegistryLog:
    kwargs = {} if wallet_pubkey_hex is None else {"wallet_pubkey_hex": wallet_pubkey_hex}
    log_obj = RegistryLog(tmp_path / "registry-log.jsonl", tmp_path / "checkpoints.jsonl", **kwargs)
    log_obj.load()
    return log_obj


def test_empty_log_head_is_genesis(tmp_path):
    log_obj = _make_log(tmp_path)
    assert log_obj.head == GENESIS
    assert log_obj.seq_len == 0
    assert log_obj.quarantined is False


def test_append_returns_seq_and_head(tmp_path):
    log_obj = _make_log(tmp_path)
    r1 = _fake_record("a")
    result = log_obj.append(r1)
    assert result["seq"] == 0
    assert result["id"] == r1["id"]
    assert result["head"] == log_obj.head
    assert log_obj.seq_len == 1


def test_append_chains_sequential_entries(tmp_path):
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    head_after_1 = log_obj.head
    log_obj.append(_fake_record("b"))
    head_after_2 = log_obj.head
    assert head_after_1 != head_after_2

    entries = log_obj.entries(0, 2)
    assert entries[0]["prev_hash"] == GENESIS
    assert entries[0]["entry_hash"] == head_after_1
    assert entries[1]["prev_hash"] == head_after_1
    assert entries[1]["entry_hash"] == head_after_2


def test_append_rejects_record_with_wrong_id(tmp_path):
    log_obj = _make_log(tmp_path)
    bad = _fake_record("a")
    bad["id"] = "0" * 64  # doesn't match its own content
    with pytest.raises(ValueError):
        log_obj.append(bad)
    assert log_obj.seq_len == 0  # rejected write must not have partially appended


def test_append_is_idempotent_on_duplicate_id(tmp_path):
    log_obj = _make_log(tmp_path)
    r1 = _fake_record("a")
    first = log_obj.append(r1)
    second = log_obj.append(dict(r1))  # resubmit identical content
    assert first == second
    assert log_obj.seq_len == 1  # no second entry created


def test_load_round_trips_a_clean_log(tmp_path):
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    writer = RegistryLog(log_path, cp_path)
    writer.load()
    writer.append(_fake_record("a"))
    writer.append(_fake_record("b"))
    expected_head = writer.head
    first_record_id = writer.entries()[0]["record_id"]

    reloaded = RegistryLog(log_path, cp_path)
    reloaded.load()
    assert reloaded.quarantined is False
    assert reloaded.seq_len == 2
    assert reloaded.head == expected_head
    assert reloaded.get_record(first_record_id) is not None


def test_log_file_created_with_0600_permissions(tmp_path):
    log_path = tmp_path / "registry-log.jsonl"
    log_obj = RegistryLog(log_path, tmp_path / "checkpoints.jsonl")
    log_obj.load()
    log_obj.append(_fake_record("a"))
    mode = log_path.stat().st_mode & 0o777
    assert mode == 0o600


def test_tampered_line_is_quarantined_on_reload(tmp_path):
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    writer = RegistryLog(log_path, cp_path)
    writer.load()
    writer.append(_fake_record("a"))
    writer.append(_fake_record("b"))

    # Flip a character inside the second line's record_id -- breaks that entry's own recomputed
    # entry_hash (the chain-hash-level break, distinct from the record-content-level break
    # exercised by test_swapped_record_body_is_quarantined_even_if_chain_hash_untouched below).
    lines = log_path.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[1])
    row["record_id"] = "f" + row["record_id"][1:]
    lines[1] = json.dumps(row)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    reloaded = RegistryLog(log_path, cp_path)
    reloaded.load()
    assert reloaded.quarantined is True
    assert reloaded.quarantine_reason is not None
    assert reloaded.seq_len == 0  # no partial trust of the clean prefix before the break
    assert reloaded.get_record(row["record_id"]) is None


def test_swapped_record_body_is_quarantined_even_if_chain_hash_untouched(tmp_path):
    # Defense-in-depth check (added beyond the literal Sentinel formula -- see log.py's load()
    # comment): mutate the stored `record` blob's content WITHOUT touching
    # seq/received_at/record_id/prev_hash/entry_hash. The {seq,received_at,record_id} chain alone
    # still verifies fine -- record_id(record) no longer matching is what must catch this.
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    writer = RegistryLog(log_path, cp_path)
    writer.load()
    writer.append(_fake_record("a"))

    lines = log_path.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[0])
    row["record"]["body"]["statement"] = "SWAPPED"
    lines[0] = json.dumps(row)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    reloaded = RegistryLog(log_path, cp_path)
    reloaded.load()
    assert reloaded.quarantined is True


def test_append_raises_when_quarantined(tmp_path):
    log_path = tmp_path / "registry-log.jsonl"
    log_path.write_text("not even json\n", encoding="utf-8")
    log_obj = RegistryLog(log_path, tmp_path / "checkpoints.jsonl")
    log_obj.load()
    assert log_obj.quarantined is True
    with pytest.raises(LogQuarantinedError):
        log_obj.append(_fake_record("a"))


def test_append_self_quarantines_on_durable_write_failure(tmp_path):
    """gap-scan 2026-08-04 (gap-registry-95894028): a durable-write failure (fsync error, disk
    full mid-write, etc.) used to just propagate the raw OSError, leaving in-memory state
    unchanged while disk state is UNCERTAIN -- the process kept serving reads and the very next
    append() would reuse the same seq/prev_hash, risking a duplicate-seq line only caught on the
    NEXT reload. append() must self-quarantine immediately instead, so no further append can
    land on top of an uncertain write, and the caller sees a clean LogQuarantinedError (app.py
    already turns that into a 503) instead of a raw OSError."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))  # one real entry on disk first
    assert log_obj.seq_len == 1

    def _boom(path, obj):
        raise OSError("simulated fsync failure")

    log_obj._append_jsonl = _boom
    with pytest.raises(LogQuarantinedError):
        log_obj.append(_fake_record("b"))
    assert log_obj.quarantined is True
    assert "append failed durably writing entry" in (log_obj.quarantine_reason or "")

    # Self-protection: a SECOND append (even without _append_jsonl failing again) must not be
    # allowed to land on top of the now-uncertain disk state.
    log_obj._append_jsonl = lambda path, obj: None  # would succeed if ever reached
    with pytest.raises(LogQuarantinedError):
        log_obj.append(_fake_record("c"))


def test_checkpoint_persists_and_root_reads_it_back(tmp_path):
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)  # F-B: pin this instance to our test key
    log_obj.append(_fake_record("a"))

    calls = []

    def real_sign_root(payload_bytes: bytes) -> str:
        calls.append(payload_bytes)
        return sk.sign(payload_bytes).hex()

    result = log_obj.checkpoint(real_sign_root, wallet_pubkey=pub_hex)
    assert result["seq"] == 1
    assert result["head"] == log_obj.head
    assert result["wallet_pubkey"] == pub_hex
    assert result["tree_head"] == log_obj.tree_head()
    # Merkle addition: checkpoint() now signs TWO independent claims with the same callback --
    # the legacy {seq,head,ts} and the new {seq,tree_head,ts} -- so this is legitimately 2 calls,
    # not 1, since that change (log.py's checkpoint() docstring covers why both are additive).
    assert len(calls) == 2

    assert log_obj.root() == result


def test_root_is_none_before_any_checkpoint(tmp_path):
    log_obj = _make_log(tmp_path)
    assert log_obj.root() is None


def test_checkpoint_rejects_empty_signature_from_callback(tmp_path):
    log_obj = _make_log(tmp_path)
    with pytest.raises(ValueError):
        log_obj.checkpoint(lambda payload: "", wallet_pubkey="cd" * 32)


def test_checkpoint_rejects_signature_that_does_not_verify(tmp_path):
    # Audit fix F10: "ab"*64 is a syntactically valid-length hex signature (128 hex chars = 64
    # bytes) but is not a REAL signature over payload_bytes for any key -- a checkpointer with a
    # key-loading bug or a stubbed-out signer must fail loudly here, not publish a garbage root.
    _, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)  # F-B: pin to pub_hex so this test isolates
    log_obj.append(_fake_record("a"))  # a bad SIGNATURE, not an (also-failing) pubkey mismatch

    with pytest.raises(ValueError):
        log_obj.checkpoint(lambda payload: "ab" * 64, wallet_pubkey=pub_hex)
    assert log_obj.root() is None  # nothing persisted -- the bad checkpoint never became "last"


def test_root_reflects_checkpoint_written_by_a_separate_log_instance(tmp_path):
    # Simulates the real deployment shape: an external checkpointer process (a DIFFERENT
    # RegistryLog instance, same on-disk files) writes a checkpoint; the API-serving instance's
    # root() must see it without a restart (log.py:root() re-reads on every call, on purpose).
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    # F-B: both instances pinned to the SAME test key -- root()'s verification is per-instance, and
    # a real deployment's separate checkpointer + API workers both pin to the one real wallet key.
    api_instance = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)
    api_instance.load()
    assert api_instance.root() is None

    checkpointer_instance = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)
    checkpointer_instance.load()
    checkpointer_instance.checkpoint(lambda payload: sk.sign(payload).hex(), wallet_pubkey=pub_hex)

    assert api_instance.root() is not None
    assert api_instance.root()["wallet_pubkey"] == pub_hex


def test_root_rejects_checkpoint_with_bad_signature(tmp_path):
    # Audit fix F5(b): checkpoint() itself can no longer PRODUCE a bad-signature checkpoint
    # (F10), so this models the remaining way one could exist on disk -- a tampered
    # checkpoints.jsonl, or some non-compliant external process writing to the same file directly.
    # root() must not serve it as if it were trustworthy just because it's shaped right.
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    log_obj = RegistryLog(log_path, cp_path)
    log_obj.load()
    log_obj.append(_fake_record("a"))

    bogus = {
        "seq": 1, "head": log_obj.head, "ts": "2026-07-10T00:00:00.000000Z",
        "wallet_signature": "ab" * 64, "wallet_pubkey": "cd" * 32,
    }
    cp_path.write_text(json.dumps(bogus, sort_keys=True) + "\n", encoding="utf-8")

    assert log_obj.root() is None  # bad signature -- treated the same as "nothing published yet"


def test_root_rejects_post_boot_checkpoint_that_contradicts_the_chain(tmp_path):
    # Fast-follow N2: load()'s chain<->checkpoint reconciliation runs ONCE at boot. A checkpoint
    # appended AFTER boot by the separate checkpointer process is otherwise only re-checked by
    # root() for its SIGNATURE (F5b) -- so a checkpoint that is genuinely wallet-signed but commits
    # to a {seq,head} that contradicts the entries this instance actually holds must STILL be
    # refused, or GET /log/root would hand out a signed root that disagrees with GET /log.
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    log_obj = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)  # F-B: pin to our test key
    log_obj.load()
    log_obj.append(_fake_record("a"))
    log_obj.append(_fake_record("b"))
    assert log_obj.quarantined is False
    assert log_obj.root() is None  # nothing published yet

    # Forge a checkpoint that is CORRECTLY signed (so it passes F5b) but whose head is NOT the
    # chain's real head at seq=2 -- exactly the post-boot divergence load() never got to reconcile.
    forged_head = "f" * 64  # well-formed 32-byte hash, but not log_obj.head
    assert forged_head != log_obj.head
    payload = {"seq": log_obj.seq_len, "head": forged_head, "ts": "2026-07-11T00:00:00.000000Z"}
    entry = {
        **payload,
        "wallet_signature": sk.sign(canonical.canonical_bytes(payload)).hex(),
        "wallet_pubkey": pub_hex,
    }
    cp_path.write_text(json.dumps(entry, sort_keys=True) + "\n", encoding="utf-8")

    # The signature is genuinely valid -- F5b alone would let it through; the chain-reconciliation
    # re-check in root() is the ONLY thing that must reject it here. F-B: instance-bound now (was
    # RegistryLog._checkpoint_signature_valid(entry) as an unbound staticmethod) since the pin lives
    # on the instance.
    assert log_obj._checkpoint_signature_valid(entry) is True
    assert log_obj.root() is None
    assert log_obj.quarantined is False  # a bad post-boot checkpoint must not brick the instance


def test_root_rejects_post_boot_checkpoint_claiming_more_entries_than_held(tmp_path):
    # Companion to the head-mismatch case above, exercising the seq>seq_len branch: a validly
    # wallet-signed post-boot checkpoint claiming MORE entries than this single-worker instance
    # holds (log rolled back, or a divergent checkpointer) must also be refused by root(), never
    # served as a root that would index past the end of the in-memory chain.
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    log_obj = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)  # F-B: pin to our test key
    log_obj.load()
    log_obj.append(_fake_record("a"))

    payload = {"seq": 5, "head": "a" * 64, "ts": "2026-07-11T00:00:00.000000Z"}  # seq 5 > seq_len 1
    entry = {
        **payload,
        "wallet_signature": sk.sign(canonical.canonical_bytes(payload)).hex(),
        "wallet_pubkey": pub_hex,
    }
    cp_path.write_text(json.dumps(entry, sort_keys=True) + "\n", encoding="utf-8")

    assert log_obj._checkpoint_signature_valid(entry) is True  # signature is real (F-B: instance-bound)
    assert log_obj.root() is None


def test_root_still_serves_a_valid_reconciling_post_boot_checkpoint(tmp_path):
    # Non-regression: the N2 re-reconciliation must NOT reject an HONEST post-boot checkpoint. A
    # separate checkpointer instance signs the real {seq,head}; the already-booted API instance's
    # root() must still serve it (this is the normal SS8 checkpointer-cron path).
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    api_instance = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)  # F-B: same pin both sides
    api_instance.load()
    api_instance.append(_fake_record("a"))
    api_instance.append(_fake_record("b"))
    assert api_instance.root() is None  # booted, nothing published yet

    checkpointer = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)
    checkpointer.load()
    published = checkpointer.checkpoint(lambda payload: sk.sign(payload).hex(), wallet_pubkey=pub_hex)

    served = api_instance.root()
    assert served is not None  # honest, reconciling checkpoint is served post-boot
    assert served["head"] == api_instance.head == published["head"]
    assert served["seq"] == api_instance.seq_len == 2


def test_load_reconciles_successfully_when_more_entries_appended_after_checkpoint(tmp_path):
    # Non-regression companion to the quarantine tests below: checkpointing mid-chain and then
    # continuing to append afterward is NORMAL operation (SS8's periodic checkpointer cron) and
    # must NOT quarantine on reload -- only a chain that actually CONTRADICTS the checkpoint should.
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    writer = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)  # F-B: pin so checkpoint()'s F10 self-verify passes
    writer.load()
    writer.append(_fake_record("a"))
    writer.append(_fake_record("b"))
    writer.checkpoint(lambda payload: sk.sign(payload).hex(), wallet_pubkey=pub_hex)  # commits seq=2
    writer.append(_fake_record("c"))  # normal continued operation after the checkpoint

    reloaded = RegistryLog(log_path, cp_path)
    reloaded.load()
    assert reloaded.quarantined is False
    assert reloaded.seq_len == 3


def test_load_reconciles_checkpoint_taken_on_empty_log(tmp_path):
    # Exercises the checkpoint_seq == 0 edge case in _verify_checkpoint_reconciles_with_chain
    # (checkpointing before anything has ever been appended) -- must compare against GENESIS
    # directly rather than indexing self._links[-1], which would silently check the WRONG entry.
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    writer = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)  # F-B: pin so checkpoint()'s F10 self-verify passes
    writer.load()
    writer.checkpoint(lambda payload: sk.sign(payload).hex(), wallet_pubkey=pub_hex)  # seq=0, head=GENESIS
    writer.append(_fake_record("a"))

    reloaded = RegistryLog(log_path, cp_path)
    reloaded.load()
    assert reloaded.quarantined is False
    assert reloaded.seq_len == 1


def test_truncated_log_below_checkpoint_quarantines_on_reload(tmp_path):
    # Audit fix F5(a): the checkpoints file publicly committed to seq=3 (wallet-signed); truncating
    # the log file back down to 2 entries afterward -- WITHOUT touching checkpoints.jsonl -- is
    # exactly a "log rolled back below a published root" attack/corruption, not normal operation.
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    writer = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)  # F-B: pin so checkpoint()'s F10 self-verify passes
    writer.load()
    writer.append(_fake_record("a"))
    writer.append(_fake_record("b"))
    writer.append(_fake_record("c"))
    writer.checkpoint(lambda payload: sk.sign(payload).hex(), wallet_pubkey=pub_hex)  # commits seq=3

    lines = log_path.read_text(encoding="utf-8").splitlines()
    log_path.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")

    # gap-scan 2026-08-04 (gap-registry-dd22a47c): pin reloaded to the SAME key that signed the
    # checkpoint -- boot-time reconciliation now verifies the checkpoint's signature before
    # trusting its seq/head (see log.py's _verify_checkpoint_reconciles_with_chain), so an
    # unpinned instance would see this checkpoint as unsigned and correctly decline to quarantine
    # over content nobody proved was ever really published. This test is about a genuinely-signed
    # checkpoint catching real tampering, so it must use the pin that makes it genuine.
    reloaded = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)
    reloaded.load()
    assert reloaded.quarantined is True
    assert reloaded.seq_len == 0  # fail-closed: no partial trust of the truncated remainder


def test_log_diverging_from_checkpoint_head_quarantines_even_if_internally_consistent(tmp_path):
    # Audit fix F5(a), the harder case: not a truncation (same eventual length, 3 entries either
    # way), but the entry AT THE CHECKPOINTED POSITION has been swapped for different content that
    # still chains correctly from genesis on its own. load()'s existing internal chain-hash replay
    # can't catch this alone -- the swapped chain is entirely self-consistent; only comparing
    # against the externally-published, wallet-signed checkpoint catches the divergence.
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    writer = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)  # F-B: pin so checkpoint()'s F10 self-verify passes
    writer.load()
    writer.append(_fake_record("a"))
    writer.append(_fake_record("b"))
    writer.checkpoint(lambda payload: sk.sign(payload).hex(), wallet_pubkey=pub_hex)  # commits to seq=2 here
    writer.append(_fake_record("c"))

    # Rebuild a same-LENGTH but different-CONTENT log: identical seq=0 entry, a DIFFERENT seq=1
    # entry (what the checkpoint actually committed to), then a third entry on top so the final
    # length still matches what's on disk (3).
    forged_path = tmp_path / "forged-registry-log.jsonl"
    forger = RegistryLog(forged_path, tmp_path / "unused-checkpoints.jsonl")
    forger.load()
    forger.append(_fake_record("a"))
    forger.append(_fake_record("DIFFERENT-b"))
    forger.append(_fake_record("c"))
    log_path.write_text(forged_path.read_text(encoding="utf-8"), encoding="utf-8")

    # gap-scan 2026-08-04 (gap-registry-dd22a47c): pin to the signing key -- see the matching
    # comment in test_truncated_log_below_checkpoint_quarantines_on_reload above.
    reloaded = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)
    reloaded.load()
    assert reloaded.quarantined is True
    assert reloaded.seq_len == 0


def test_unsigned_checkpoint_contradicting_the_chain_does_not_quarantine(tmp_path):
    """gap-scan 2026-08-04 (gap-registry-dd22a47c): _load_last_checkpoint()'s trust gate only
    checks SHAPE (right keys, right types) -- before this fix, boot-time reconciliation then
    treated ANY shape-valid checkpoint's {seq,head} as evidence worth quarantining over, without
    ever verifying it was genuinely signed by the pinned wallet key. That let anyone with mere
    file-write access to checkpoints.jsonl (never the wallet's private key) forge a seq/head that
    contradicts the real chain and DoS the whole registry. A checkpoint whose signature doesn't
    verify must fall back to untrusted (no root), never quarantine over its unverified content."""
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    log_obj = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)
    log_obj.load()
    log_obj.append(_fake_record("a"))  # real seq_len == 1

    # A shape-valid checkpoint (right keys, right types) that CONTRADICTS the real chain --
    # claims seq=1/head="ab"*32, which will never match the real entry_hash at seq 0 -- but
    # signed with neither the pinned key nor any real signature at all (file-write-only forgery,
    # no wallet key needed).
    forged = {
        "seq": 1, "head": "ab" * 32, "ts": "2026-01-01T00:00:00.000000Z",
        "wallet_signature": "00" * 64, "wallet_pubkey": "11" * 32,  # NOT pub_hex
    }
    cp_path.write_text(json.dumps(forged) + "\n", encoding="utf-8")

    reloaded = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)
    reloaded.load()
    assert reloaded.quarantined is False, (
        "an unsigned/forged checkpoint that merely contradicts the chain wrongly quarantined "
        "the whole log -- file-write access to checkpoints.jsonl alone should never be enough "
        "to DoS the registry without the actual wallet key"
    )
    assert reloaded.seq_len == 1  # the real chain is untouched and still fully trusted
    assert reloaded.root() is None  # the forged checkpoint itself is never trusted either


def test_root_refuses_to_serve_from_a_quarantined_log(tmp_path):
    """gap-scan 2026-08-04 (gap-registry-226f79b2): root() itself didn't check self.quarantined.
    A genuinely wallet-signed seq=0/head=GENESIS checkpoint reconciles TRIVIALLY -- its own
    seq==0 branch in _checkpoint_reconciles_with_chain only checks head==GENESIS, never actually
    examines self._links -- so it would keep "reconciling" and getting served even after later
    tampering quarantines the log for an unrelated reason. app.py's only caller already gates on
    _quarantine_problem() first (verified: root() has exactly one production call site), so this
    was not reachable via the real HTTP API -- but root() itself must never serve from a
    quarantined instance regardless of caller."""
    log_path = tmp_path / "registry-log.jsonl"
    cp_path = tmp_path / "checkpoints.jsonl"
    sk, pub_hex = _wallet_keypair()
    writer = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)
    writer.load()
    writer.checkpoint(lambda payload: sk.sign(payload).hex(), wallet_pubkey=pub_hex)  # seq=0/GENESIS
    writer.append(_fake_record("a"))
    writer.append(_fake_record("b"))

    # Tamper with the SECOND log line (unrelated to the seq=0 checkpoint above) -- breaks the
    # internal chain hash, same pattern as test_tampered_line_is_quarantined_on_reload.
    lines = log_path.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[1])
    row["record_id"] = "f" + row["record_id"][1:]
    lines[1] = json.dumps(row)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    reloaded = RegistryLog(log_path, cp_path, wallet_pubkey_hex=pub_hex)
    reloaded.load()
    assert reloaded.quarantined is True

    assert reloaded.root() is None, (
        "root() served a checkpoint from a quarantined log -- the seq=0/GENESIS checkpoint "
        "trivially reconciles regardless of the (quarantined) chain state, so root() must check "
        "self.quarantined itself rather than relying on every caller to gate it first"
    )


def test_mutating_the_callers_dict_after_append_does_not_corrupt_the_stored_record(tmp_path):
    """gap-registry-ffb72f90: append() used to store the CALLER's own dict object by reference
    in self._records, not a copy. A caller that retains a reference and mutates it after
    append() returns would silently corrupt every future get_record()/iter_records() read, even
    though the durable JSONL write and the id/hash-chain entry were already computed against the
    ORIGINAL, unmutated content -- the in-memory cache would drift from both disk and its own
    record_id."""
    log_obj = _make_log(tmp_path)
    record = _fake_record("a")
    original_statement = record["body"]["statement"]
    rid = record["id"]

    log_obj.append(record)
    # The caller retains `record` and mutates it in place -- a realistic pattern (e.g. reusing a
    # buffer, or a caller that doesn't realize append() might keep the reference).
    record["body"]["statement"] = "TAMPERED-AFTER-APPEND"
    record["issuer"] = "did:key:zSomeoneElseEntirely"

    stored = log_obj.get_record(rid)
    assert stored["body"]["statement"] == original_statement, (
        "get_record() served a mutation the caller made to their OWN dict after append() "
        "returned -- the in-memory record is aliased to the caller's object, not an independent copy"
    )
    assert stored["issuer"] != "did:key:zSomeoneElseEntirely"

    iterated = {link.record_id: rec for link, rec in log_obj.iter_records()}
    assert iterated[rid]["body"]["statement"] == original_statement, (
        "iter_records() also served the caller's post-append mutation"
    )

    # On-disk truth was never at risk (JSONL write happens before the cache write and the bytes
    # are already flushed+fsynced) -- confirm reload from disk agrees with the in-memory cache,
    # not with the caller's later mutation.
    reloaded = _make_log(tmp_path)
    assert reloaded.get_record(rid)["body"]["statement"] == original_statement
