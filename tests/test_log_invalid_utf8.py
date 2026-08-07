"""Regression test for the gap-scan 2026-08-04 fix: invalid UTF-8 bytes anywhere in the log or
checkpoints file must fail closed (quarantine / _last_root=None) rather than raise UnicodeDecodeError
uncaught out of load() and crash create_app() at boot -- load()'s own comment already states this
exact invariant ("never escape load() as an uncaught 500 that stops boot entirely") for every other
tamper class; this proves it now holds for encoding errors too."""
from __future__ import annotations

import json

import pytest

from log import GENESIS
from test_log import _fake_record, _make_log, _wallet_keypair


def test_invalid_utf8_in_log_file_is_quarantined_not_raised(tmp_path):
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    assert not log_obj.quarantined

    # Append a line with a byte sequence that is not valid UTF-8 anywhere in it.
    with log_obj.path.open("ab") as f:
        f.write(b'{"seq": 1, "broken": "\xff\xfe not utf-8"}\n')

    reloaded = _make_log(tmp_path)  # must not raise UnicodeDecodeError
    assert reloaded.quarantined is True
    assert "invalid UTF-8" in (reloaded.quarantine_reason or "")


def test_invalid_utf8_in_checkpoints_file_fails_closed_to_no_root(tmp_path):
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    log_obj.checkpoints_path.write_bytes(b'{"seq": 0, \xff\xfe garbage}\n')

    reloaded = _make_log(tmp_path)  # must not raise UnicodeDecodeError
    assert reloaded.quarantined is False  # checkpoints corruption doesn't quarantine the LOG
    assert reloaded.root() is None  # but the bad checkpoint is never trusted


def test_non_object_json_row_is_quarantined_not_a_typeerror(tmp_path):
    """gap-scan 2026-08-04: a syntactically valid JSON value that isn't an object (e.g. a bare
    'null' or a list) passed json.loads() cleanly, then row["seq"] raised TypeError -- NOT
    KeyError, so it escaped the existing exception handler uncaught."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    with log_obj.path.open("a", encoding="utf-8") as f:
        f.write("null\n")

    reloaded = _make_log(tmp_path)  # must not raise TypeError
    assert reloaded.quarantined is True
    assert "invalid JSON row shape" in (reloaded.quarantine_reason or "")


def test_seq_as_json_bool_is_quarantined_not_silently_accepted(tmp_path):
    """gap-scan 2026-08-04: bool is an int subclass in Python (False == 0), so a JSON
    "seq": false line satisfied `seq != len(links)` for the FIRST entry (False != 0 is False)
    without ever being rejected -- the resulting ChainLink would carry a bool where every caller
    expects a real int. Doesn't need a correct hash: the type check must reject this before ever
    reaching hash verification."""
    log_obj = _make_log(tmp_path)
    bad_line = json.dumps({
        "seq": False, "received_at": "2026-01-01T00:00:00.000000Z",
        "record_id": "ab" * 32, "prev_hash": "00" * 32, "entry_hash": "11" * 32,
        "record": {"fake": True},
    })
    log_obj.path.write_text(bad_line + "\n", encoding="utf-8")

    reloaded = _make_log(tmp_path)  # must not silently accept seq=False as seq=0
    assert reloaded.quarantined is True
    assert "seq is not a valid integer" in (reloaded.quarantine_reason or "")


def test_received_at_as_json_int_is_quarantined_not_silently_accepted(tmp_path):
    """gap-scan 2026-08-04 (gap-registry-9663e905): received_at had no explicit type check --
    only seq did. An int received_at that is ALSO baked consistently into a forged entry_hash
    (i.e. genesis-link forgery, where an attacker controls the whole first line) would otherwise
    pass canonicalization (assert_jcs_safe accepts in-range ints just like strings) and the
    entry_hash comparison, reaching a ChainLink with a non-str received_at with no explicit
    rejection. Doesn't need a correct hash for a NON-genesis line (seq/prev_hash mismatch would
    already catch that) -- this specifically forges seq=0/prev_hash=GENESIS so only the new
    received_at type check is exercised, not the ordering check."""
    log_obj = _make_log(tmp_path)
    import canonical
    from log import GENESIS, _entry_hash, _entry_payload
    bad_received_at = 1700000000
    fake_record = {"fake": True}
    rid = canonical.record_id(fake_record)
    entry_hash = _entry_hash(GENESIS, _entry_payload(0, bad_received_at, rid))
    bad_line = json.dumps({
        "seq": 0, "received_at": bad_received_at,
        "record_id": rid, "prev_hash": GENESIS, "entry_hash": entry_hash,
        "record": fake_record,
    })
    log_obj.path.write_text(bad_line + "\n", encoding="utf-8")

    reloaded = _make_log(tmp_path)  # must not silently accept an int received_at
    assert reloaded.quarantined is True
    assert "received_at is not a string" in (reloaded.quarantine_reason or "")


@pytest.mark.parametrize("bad_received_at", [
    "not-a-timestamp",
    "",
    "2026-01-01",                          # valid ISO date, but missing micros -- not canonical
    "2026-01-01T00:00:00.000000+05:00",    # valid ISO datetime, but not UTC 'Z' -- not canonical
])
def test_received_at_as_garbage_string_is_quarantined_not_silently_accepted(tmp_path, bad_received_at):
    """gap-scan 2026-08-04 (gap-registry-80ea274b), follow-up on gap-registry-9663e905: a
    type-correct-but-garbage received_at (any str at all, not just non-str) still passed with no
    explicit check on its FORMAT. append() (the only legitimate writer) always produces
    canonical.canonical_occurred_at()'s exact iso8601-utc-micros-Z form, so anything that doesn't
    round-trip through that exact function is rejected -- forged consistently into a matching
    entry_hash (genesis-line forgery) so only the new format check is exercised, not seq/prev_hash
    ordering or the content-hash check."""
    log_obj = _make_log(tmp_path)
    import canonical
    from log import GENESIS, _entry_hash, _entry_payload
    fake_record = {"fake": True}
    rid = canonical.record_id(fake_record)
    entry_hash = _entry_hash(GENESIS, _entry_payload(0, bad_received_at, rid))
    bad_line = json.dumps({
        "seq": 0, "received_at": bad_received_at,
        "record_id": rid, "prev_hash": GENESIS, "entry_hash": entry_hash,
        "record": fake_record,
    })
    log_obj.path.write_text(bad_line + "\n", encoding="utf-8")

    reloaded = _make_log(tmp_path)  # must not silently accept a garbage received_at
    assert reloaded.quarantined is True
    assert "received_at is not a valid iso8601-utc-micros-Z timestamp" in (reloaded.quarantine_reason or "")


def test_well_formed_received_at_is_accepted_control(tmp_path):
    """Non-regression control: the new format check must not reject a genuinely well-formed,
    canonical received_at -- proves the check isn't accidentally over-strict."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    assert log_obj.quarantined is False

    reloaded = _make_log(tmp_path)
    assert reloaded.quarantined is False
    assert len(reloaded._links) == 1


def test_deeply_nested_json_line_is_quarantined_not_a_recursionerror(tmp_path):
    """gap-scan 2026-08-04: json.loads() can raise RecursionError (not JSONDecodeError) on
    deeply nested-but-syntactically-valid JSON -- the only handler around it caught
    JSONDecodeError specifically, so this escaped uncaught."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    nested = "[" * 20000 + "]" * 20000
    with log_obj.path.open("a", encoding="utf-8") as f:
        f.write(nested + "\n")

    reloaded = _make_log(tmp_path)  # must not raise RecursionError
    assert reloaded.quarantined is True
    assert "invalid JSON" in (reloaded.quarantine_reason or "")


def test_deeply_nested_checkpoint_json_fails_closed_to_no_root(tmp_path):
    """gap-scan 2026-08-04: _load_last_checkpoint() only caught json.JSONDecodeError, so a
    syntactically-valid-but-pathologically-nested checkpoints line raised RecursionError
    uncaught out of __init__ (== crashed create_app() at boot) instead of falling back to
    _last_root=None like every other checkpoint corruption class already does."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    nested = "[" * 20000 + "]" * 20000
    log_obj.checkpoints_path.write_text(nested + "\n", encoding="utf-8")

    reloaded = _make_log(tmp_path)  # must not raise RecursionError
    assert reloaded.quarantined is False  # checkpoints corruption doesn't quarantine the LOG
    assert reloaded.root() is None  # but the bad checkpoint is never trusted


@pytest.mark.parametrize("garbage_checkpoint", ["42", '"oops"', "[1,2,3]", "true", "null"])
def test_non_object_checkpoint_json_falls_back_to_no_root_not_quarantine(tmp_path, garbage_checkpoint):
    """gap-scan 2026-08-04: a valid-JSON-but-non-object checkpoint line (a stray 42/"oops"/
    [1,2,3]/true) used to sail through _load_last_checkpoint() unchanged, then reach
    _verify_checkpoint_reconciles_with_chain() -- which is NOT caught by its `checkpoint is None`
    guard, proceeds to _checkpoint_reconciles_with_chain(), hits a TypeError on checkpoint["seq"]
    for a non-dict, and QUARANTINES THE WHOLE LOG over a malformed checkpoint line -- even though
    the actual chain is untouched. Must fall back to _last_root=None (same policy as every other
    checkpoint corruption class here), never quarantine the log over this."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    log_obj.checkpoints_path.write_text(garbage_checkpoint + "\n", encoding="utf-8")

    reloaded = _make_log(tmp_path)  # must NOT quarantine
    assert reloaded.quarantined is False, \
        f"malformed checkpoint {garbage_checkpoint!r} wrongly quarantined the whole log"
    assert reloaded.root() is None


def test_oversized_integer_json_line_is_quarantined_not_a_valueerror(tmp_path):
    """gap-registry-80c61329: json.loads() raises a bare ValueError (not JSONDecodeError, not
    RecursionError) when an integer literal exceeds CPython's own int-string conversion digit
    limit (default 4300 digits, PEP 748-adjacent hardening) -- the only handler around it caught
    (json.JSONDecodeError, RecursionError) specifically, so this escaped uncaught."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    huge_int_line = '{"seq": ' + "9" * 5000 + "}"
    with log_obj.path.open("a", encoding="utf-8") as f:
        f.write(huge_int_line + "\n")

    reloaded = _make_log(tmp_path)  # must not raise ValueError
    assert reloaded.quarantined is True
    assert "invalid JSON" in (reloaded.quarantine_reason or "")


def test_oversized_integer_checkpoint_json_fails_closed_to_no_root(tmp_path):
    """gap-registry-80c61329: _load_last_checkpoint() only caught (json.JSONDecodeError,
    RecursionError), so a syntactically-valid-but-oversized-integer checkpoints line raised
    ValueError uncaught out of __init__ (== crashed create_app() at boot) instead of falling
    back to _last_root=None like every other checkpoint corruption class already does."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    huge_int_line = '{"seq": ' + "9" * 5000 + "}"
    log_obj.checkpoints_path.write_text(huge_int_line + "\n", encoding="utf-8")

    reloaded = _make_log(tmp_path)  # must not raise ValueError
    assert reloaded.quarantined is False  # checkpoints corruption doesn't quarantine the LOG
    assert reloaded.root() is None  # but the bad checkpoint is never trusted


@pytest.mark.parametrize("garbage_checkpoint", [
    '{"garbage": true}',                                    # not a checkpoint shape at all
    '{"seq": 1}',                                            # missing head/ts/wallet_*
    '{"seq": 1, "head": "ab"}',                               # missing ts/wallet_*
    '{"seq": 1, "head": "ab", "ts": "x", "wallet_signature": "y"}',  # missing wallet_pubkey
])
def test_incomplete_checkpoint_dict_falls_back_to_no_root_not_quarantine(tmp_path, garbage_checkpoint):
    """gap-scan 2026-08-04 follow-up: isinstance(dict) alone still let a well-formed-but-
    incomplete dict through as _last_root -- it IS a dict, so the earlier fix's own check passed,
    but reconciliation later does checkpoint["seq"]/["head"] and hits a KeyError, caught by
    _checkpoint_reconciles_with_chain's own try/except as "malformed (missing seq/head)" -- which
    STILL quarantines the whole log via _verify_checkpoint_reconciles_with_chain, the exact same
    over-broad consequence as the non-dict case, just reached via a dict missing required keys
    instead of not being a dict at all."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    log_obj.checkpoints_path.write_text(garbage_checkpoint + "\n", encoding="utf-8")

    reloaded = _make_log(tmp_path)  # must NOT quarantine
    assert reloaded.quarantined is False, \
        f"incomplete checkpoint {garbage_checkpoint!r} wrongly quarantined the whole log"
    assert reloaded.root() is None


@pytest.mark.parametrize("garbage_checkpoint", [
    # all 5 required keys present (passes _CHECKPOINT_REQUIRED_KEYS), but seq/head have the
    # wrong TYPE -- _checkpoint_reconciles_with_chain's own type check on seq (or the head
    # equality check) then reads as a genuine chain-vs-checkpoint contradiction and quarantines.
    '{"seq": "not-a-number", "head": "ab", "ts": "x", "wallet_signature": "y", "wallet_pubkey": "z"}',
    '{"seq": true, "head": "ab", "ts": "x", "wallet_signature": "y", "wallet_pubkey": "z"}',
    '{"seq": -1, "head": "ab", "ts": "x", "wallet_signature": "y", "wallet_pubkey": "z"}',
    '{"seq": 1.5, "head": "ab", "ts": "x", "wallet_signature": "y", "wallet_pubkey": "z"}',
    '{"seq": 1, "head": ["not", "a", "string"], "ts": "x", "wallet_signature": "y", "wallet_pubkey": "z"}',
])
def test_complete_shaped_checkpoint_with_malformed_values_falls_back_to_no_root_not_quarantine(
    tmp_path, garbage_checkpoint
):
    """gap-scan 2026-08-04 follow-up (gap-registry-cf18058f): key PRESENCE alone (the previous
    fix) still let a complete-shaped-but-malformed-VALUE checkpoint through as _last_root --
    reconciliation's own type check on seq (or a head that can never equal anything real) then
    reads as a genuine chain-vs-checkpoint contradiction and quarantines the whole log, the exact
    same over-broad consequence as the non-dict/missing-key cases, just reached via a checkpoint
    that has every required KEY but a corrupt VALUE."""
    log_obj = _make_log(tmp_path)
    log_obj.append(_fake_record("a"))
    log_obj.checkpoints_path.write_text(garbage_checkpoint + "\n", encoding="utf-8")

    reloaded = _make_log(tmp_path)  # must NOT quarantine
    assert reloaded.quarantined is False, \
        f"malformed-value checkpoint {garbage_checkpoint!r} wrongly quarantined the whole log"
    assert reloaded.root() is None


def test_log_file_open_oserror_quarantines_not_crashes(tmp_path):
    """gap-scan 2026-08-04 (gap-registry-c73c6ef7): open() itself was outside any OSError
    handler -- a TOCTOU race, permission error, or disk I/O fault would escape load() uncaught
    and crash create_app() at boot, same invariant every content-parsing error in this file
    already upholds, just one layer earlier (I/O, not content). A directory where a file is
    expected is a portable, no-special-permissions way to trigger a real OSError on open("rb")
    (IsADirectoryError on POSIX)."""
    (tmp_path / "registry-log.jsonl").mkdir()
    log_obj = _make_log(tmp_path)  # must not raise
    assert log_obj.quarantined is True
    assert "could not open log file" in (log_obj.quarantine_reason or "")


def test_checkpoints_file_open_oserror_falls_back_to_no_root_not_quarantine(tmp_path):
    """Same gap, checkpoints.jsonl side -- same fail-closed policy as every other checkpoint
    corruption class here: _last_root=None, never quarantine the whole log over it."""
    (tmp_path / "checkpoints.jsonl").mkdir()
    log_obj = _make_log(tmp_path)  # must not raise
    assert log_obj.quarantined is False
    assert log_obj.root() is None


class _FakeFileHandle:
    """A file-like object whose iteration raises OSError -- simulates a genuine disk fault
    partway through a read (not just at open() time), which the open()-only fix
    (gap-registry-c73c6ef7) doesn't catch."""

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def __iter__(self):
        raise OSError("simulated I/O fault during read")
        yield  # pragma: no cover -- unreachable, only makes this a generator function


class _FakePath:
    """Mimics just enough of pathlib.Path to exercise load()/_load_last_checkpoint()'s open()
    call while injecting _FakeFileHandle as what open() returns. __fspath__ points at a real,
    nonexistent path so _quarantine()'s own os.chmod() attempt fails closed with a normal,
    already-handled OSError (FileNotFoundError) instead of a TypeError from an incompatible
    fake."""

    def __init__(self, real_path):
        self._real_path = real_path

    def exists(self):
        return True

    def open(self, mode):
        return _FakeFileHandle()

    def __fspath__(self):
        return str(self._real_path)


def test_log_file_mid_read_oserror_quarantines_not_crashes(tmp_path):
    """gap-scan 2026-08-04 (gap-registry-e08e64c8): the open()-only fix left iteration/close
    outside any OSError handler -- a read() failing mid-file, or the context manager's own
    __exit__ raising, would still escape load() uncaught and crash create_app() at boot."""
    log_obj = _make_log(tmp_path)  # boots clean first (no path/checkpoints files yet)
    log_obj.path = _FakePath(tmp_path / "registry-log.jsonl")
    log_obj.load()  # must not raise
    assert log_obj.quarantined is True
    assert "error reading log file" in (log_obj.quarantine_reason or "")


def test_checkpoints_file_mid_read_oserror_falls_back_to_no_root_not_quarantine(tmp_path):
    """Same gap, checkpoints.jsonl side."""
    log_obj = _make_log(tmp_path)
    log_obj.checkpoints_path = _FakePath(tmp_path / "checkpoints.jsonl")
    log_obj.load()  # must not raise
    assert log_obj.quarantined is False
    assert log_obj.root() is None


def test_well_formed_checkpoint_with_valid_seq_zero_still_trusted(tmp_path):
    """Control: seq=0 is a legitimate value (checkpoint signed while the chain was empty) --
    the new seq>=0 check must not reject it.

    UPDATED gap-registry-191378f0 (2026-08-05): _load_last_checkpoint()'s walk-back now also
    requires a valid wallet signature (not just shape), so this control must use a genuinely
    signed checkpoint -- the old placeholder wallet_signature="y"/wallet_pubkey="z" values would
    now (correctly) fail that check and no longer prove what this test is actually about (that
    seq=0 clears the shape/range gate, not a signature check). Calling checkpoint() on a log
    with zero appended records naturally produces a real, wallet-signed seq=0/head=GENESIS
    checkpoint -- the exact "signed while the chain was empty" scenario the docstring names."""
    sk, pub_hex = _wallet_keypair()
    log_obj = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    checkpoint = log_obj.checkpoint(lambda payload: sk.sign(payload).hex(), wallet_pubkey=pub_hex)
    assert checkpoint["seq"] == 0
    assert checkpoint["head"] == GENESIS

    reloaded = _make_log(tmp_path, wallet_pubkey_hex=pub_hex)
    assert reloaded.quarantined is False
    assert reloaded._last_root == checkpoint
