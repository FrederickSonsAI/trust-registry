"""Regression test for the gap-scan 2026-08-04 fix: load() must quarantine a duplicate record_id
instead of silently collapsing it in the _records/_links_by_id/_issuer_counts indexes while still
counting it twice in _links (which the Merkle tree is built over -- see merkle.py's leaves()).

append()'s own idempotency check means this can never happen via the live write path -- this test
constructs the on-disk condition directly (hand-appending a second, correctly-chained line with a
REUSED record_id) to prove load()'s replay-time defense actually catches it, matching every other
tamper class this loop already quarantines on (chain break, content/id mismatch, bad JSON)."""
from __future__ import annotations

import json

from log import _entry_hash, _entry_payload
from test_log import _fake_record, _make_log


def test_duplicate_record_id_on_reload_is_quarantined(tmp_path):
    log_obj = _make_log(tmp_path)
    r1 = log_obj.append(_fake_record("a"))
    log_obj.append(_fake_record("b"))
    assert not log_obj.quarantined

    # Hand-craft a THIRD, correctly-chained line that reuses r1's record_id and (necessarily, since
    # content_id must equal rid) its exact record content -- a validly chained duplicate is only
    # constructible this way, by direct file access, never through append()'s own guard.
    rid = r1["id"]
    record = log_obj.get_record(rid)
    seq = log_obj.seq_len
    prev_hash = log_obj.head
    received_at = "2026-08-04T00:00:00.000000Z"
    entry_hash = _entry_hash(prev_hash, _entry_payload(seq, received_at, rid))
    dup_line = {"seq": seq, "received_at": received_at, "record_id": rid,
                "prev_hash": prev_hash, "entry_hash": entry_hash, "record": record}
    with log_obj.path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(dup_line) + "\n")

    reloaded = _make_log(tmp_path)
    reloaded.load()
    assert reloaded.quarantined is True
    assert "duplicate record_id" in (reloaded.quarantine_reason or "")
