"""Append-only, hash-chained record log for the Trust Registry (Phase A).

Pipeline position: sits behind canonical.verify_record() — app.py verifies a record FIRST, then
hands it to RegistryLog.append(), which is the only place records become durable / query-able.
Ground-truthed against sentinel/core/src/audit.rs, adapted from Rust's plain format-string payload
to this repo's JSON/JCS canonicalization per TRUST-REGISTRY-DESIGN-v1.md SS5:

    GENESIS    = 64 hex zeros
    entry      = {"seq": int, "received_at": iso8601-utc-micros-Z, "record_id": hex}
    entry_hash = sha256(prev_hash + "\\n" + JCS(entry)).hex()

A record's own `id` (canonical.record_id) already commits to its full signed content; the log's
ONLY job is to commit to *order* — that the Nth accepted record really is what we said it was,
appended Nth, never reordered/edited/dropped since. Boot-time load() replays the whole chain and
QUARANTINES (refuses to serve or extend) a log that doesn't verify end-to-end — mirrors Sentinel's
`AuditLog::from_records`, which rejects a tampered persisted log outright rather than trusting a
"clean" prefix up to the break. load() also cross-checks the replayed chain against the last
published checkpoint, if any (audit fix F5): an internally-self-consistent chain can still have
been rolled back or had its tail swapped for a different-but-equally-self-consistent history since
a checkpoint publicly committed to a specific {seq, head} — only comparing against that external,
wallet-signed claim can catch that. root() separately verifies the served checkpoint's own
wallet_signature before handing it back (also F5), and checkpoint() verifies its own sign_root()
output before persisting anything (F10) -- three related but distinct fail-closed gates; see each
method's own docstring for exactly what it catches.

Non-custodial boundary: this module never reads a wallet seed. checkpoint() takes `sign_root` as a
caller-supplied callback (bytes -> hex signature string) so the orchestrator plugs in the real
checkout-wallet signer; this file only ever sees the callback and the (public, non-secret)
wallet_pubkey string the caller also passes in. The signature VERIFICATION added by F5/F10 only
ever needs the public key, never the seed, so this boundary holds unchanged.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import canonical
import merkle

GENESIS = "0" * 64  # sentinel/core/src/audit.rs::GENESIS, ported verbatim (64 hex zeros)

# gap-scan 2026-08-04: the minimal shape a checkpoint dict must have before
# _load_last_checkpoint() will trust it as _last_root -- exactly the keys both
# _checkpoint_reconciles_with_chain (seq, head) and _checkpoint_signature_valid (+ ts,
# wallet_signature, wallet_pubkey) unconditionally subscript. tree_head/tree_signature are
# deliberately NOT included: checkpoint()'s own docstring notes older checkpoints predate those
# two fields and must still verify.
_CHECKPOINT_REQUIRED_KEYS = frozenset({"seq", "head", "ts", "wallet_signature", "wallet_pubkey"})

# Audit fix F-B (MEDIUM, 2026-07-18): the real checkout wallet's ed25519 public key (raw 32-byte
# hex, XRPL 'ED' prefix stripped) -- the ONLY key _checkpoint_signature_valid will ever accept a
# checkpoint signature from. PINNED here rather than read from the checkpoint payload itself (see
# that method's docstring for why trusting an embedded pubkey is self-referential and doesn't
# actually authenticate anything).
#
# Sourced from -- and cross-checked to agree with -- three independent places, none of which is
# "this file's own say-so": (1) the checkout wallet's own non-secret `public_key` field at
# /opt/preacher/foundry/data/wallet/checkout-wallet.json (2) wallet_signer.load_signer(), which
# re-derives this same value from the seed via xrpl-py and self-verifies the two agree before ever
# handing back a signer (3) the "registry-log-root" attestation already published + XRPL-cross-
# signed at /.well-known/attestations.json (`wallet_pubkey_raw`), independently checkable against
# account rJRUQHSoA63wpkv1bWzykNnRdBewyAtPNU's on-ledger SigningPubKey at xrpscan.com. All three
# agree on this exact value (checked 2026-07-18 while making this fix).
#
# Deliberately hardcoded, not loaded from the wallet file at request time: this module's own
# non-custodial boundary (see module docstring) is that it never reads a wallet seed, and the
# checkout-wallet.json file co-locates the seed right next to this public field -- so importing
# that file from the read-hot verification path (root() re-reads on every GET /log/root) would add
# a live runtime dependency on the seed-bearing file for zero benefit over a constant that only
# ever needs to change if the checkout wallet itself is ever rotated (an out-of-band, operator-driven
# event -- update this constant then, from the same three sources, not from user input).
CHECKOUT_WALLET_PUBKEY_HEX = "6cdc6c71f432a9fdc159f3b75502a701a279d500bc3bd28b44720f352ac8728f"

# Default next to this file (not CWD -- gunicorn/systemd's cwd is not guaranteed to be this dir;
# same reasoning as fifty50/core/attribution_signing.py's _DEFAULT_KEY_PATH).
_DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_LOG_PATH = _DATA_DIR / "registry-log.jsonl"
DEFAULT_CHECKPOINTS_PATH = _DATA_DIR / "checkpoints.jsonl"


class LogQuarantinedError(RuntimeError):
    """Raised on any attempt to append to (or otherwise trust) a log whose on-disk chain failed
    replay-verification at boot. Fail-closed: a quarantined log accepts nothing further until a
    human replaces the file — silently "healing" by truncating to the last good entry would hide
    exactly the tampering this log exists to catch."""


@dataclass(frozen=True)
class ChainLink:
    seq: int
    received_at: str
    record_id: str
    prev_hash: str
    entry_hash: str


def _entry_payload(seq: int, received_at: str, record_id: str) -> dict:
    return {"seq": seq, "received_at": received_at, "record_id": record_id}


def _entry_hash(prev_hash: str, entry: dict) -> str:
    # UTF-8 has no cross-codepoint state, so "concat strings then encode" == "encode pieces then
    # concat bytes" -- matches audit.rs's three sequential hasher.update() calls byte-for-byte.
    body = canonical.canonical_bytes(entry)
    return hashlib.sha256(prev_hash.encode("utf-8") + b"\n" + body).hexdigest()


class RegistryLog:
    def __init__(
        self,
        log_path: Path = DEFAULT_LOG_PATH,
        checkpoints_path: Path = DEFAULT_CHECKPOINTS_PATH,
        wallet_pubkey_hex: str = CHECKOUT_WALLET_PUBKEY_HEX,
    ):
        # F-B: same injection pattern as log_path/checkpoints_path above -- production (create_app(),
        # anchor.py) never passes this, so it's always pinned to the one real checkout-wallet key;
        # tests inject a throwaway synthetic keypair via this param to exercise the real
        # verify() call without needing the actual wallet.
        self._wallet_pubkey_hex = wallet_pubkey_hex
        self.path = Path(log_path)
        self.checkpoints_path = Path(checkpoints_path)
        self._links: list[ChainLink] = []
        # gap-scan 2026-08-04 (gap-registry-88838742): _leaves() used to re-leaf-hash EVERY entry
        # from scratch on every single call -- and it's called on every proof/tree_head request --
        # making each HTTP request O(seq_len) instead of O(1) for this half of the work. Maintained
        # incrementally the exact same way _links_by_id/_issuer_counts already are below: reset
        # alongside _links at every reset/reload site, appended to alongside _links.append() in
        # append(). Safe because _links is append-only in steady state (see class docstring); the
        # one wholesale replacement (load()'s replay) rebuilds this cache in the same statement.
        self._leaf_hash_cache: list[bytes] = []
        self._records: dict[str, dict] = {}
        # F3b: id -> ChainLink so get_entry() is O(1) instead of scanning self._links. F6b: issuer
        # -> lifetime record count so the per-DID cap is enforced in O(1) at append time (identity_
        # state's O(n) walk is display-only). Both rebuilt in load(), maintained in append(), and
        # reset in _quarantine() alongside _links/_records so a quarantined log has empty indexes.
        self._links_by_id: dict[str, ChainLink] = {}
        self._issuer_counts: dict[str, int] = {}
        self.quarantined = False
        self.quarantine_reason: str | None = None
        self._last_root: dict | None = None

    # --- properties -----------------------------------------------------------------------------

    @property
    def head(self) -> str:
        return self._links[-1].entry_hash if self._links else GENESIS

    @property
    def seq_len(self) -> int:
        return len(self._links)

    # --- boot -----------------------------------------------------------------------------------

    def load(self) -> None:
        """Replay the on-disk log from genesis, verifying every link. On the FIRST broken link,
        quarantine the whole log (Sentinel's from_records semantics: no partial trust of a "clean"
        prefix before the break) rather than serving a possibly-tampered index. Audit fix F5: after
        a clean internal replay, ALSO cross-check against the last published checkpoint (see
        _verify_checkpoint_reconciles_with_chain) -- an internally-consistent chain alone isn't
        enough evidence if it contradicts a claim this log already published and had signed."""
        self._links = []
        self._leaf_hash_cache = []
        self._records = {}
        self._links_by_id = {}
        self._issuer_counts = {}
        self.quarantined = False
        self.quarantine_reason = None

        if self.path.exists():
            prev = GENESIS
            links: list[ChainLink] = []
            records: dict[str, dict] = {}
            # gap-scan 2026-08-04: opened as bytes, decoded per-line explicitly. Opening with
            # encoding="utf-8" made TextIOWrapper decode during iteration itself -- invalid UTF-8
            # anywhere in the file raised UnicodeDecodeError OUTSIDE every try/except below,
            # escaping load() uncaught and crashing create_app() at boot. Every other tamper class
            # in this loop quarantines (see the comment at line ~189 above: "never escape load() as
            # an uncaught 500 that stops boot entirely") -- this one didn't.
            # gap-scan 2026-08-04 (gap-registry-c73c6ef7): the open() itself was outside any
            # OSError handler -- a TOCTOU race (file removed/renamed between the .exists() check
            # above and this open), a permission error, or a disk I/O fault would escape load()
            # uncaught and crash create_app() at boot, same invariant violation as every content-
            # parsing error already fixed above, just one layer earlier (I/O, not content).
            try:
                fh = self.path.open("rb")
            except OSError as exc:
                self._quarantine(f"could not open log file: {exc}")
                return
            # gap-scan 2026-08-04 (gap-registry-e08e64c8): the open()-only fix above still left
            # iteration/close outside any OSError handler -- a read() failing mid-file (not just
            # at open time) or the context manager's own __exit__ raising would still escape
            # uncaught and crash boot. Same fail-closed policy either way: quarantine.
            try:
                with fh:
                    for lineno, raw_bytes in enumerate(fh):
                        try:
                            line = raw_bytes.decode("utf-8").strip()
                        except UnicodeDecodeError as exc:
                            self._quarantine(f"line {lineno}: invalid UTF-8 ({exc})")
                            return
                        if not line:
                            continue
                        try:
                            row = json.loads(line)
                        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                            # gap-scan 2026-08-04: RecursionError (a deeply-nested-but-syntactically-
                            # valid JSON line) used to escape this try uncaught -- the same
                            # never-escape-load()-as-an-uncaught-500 invariant this whole loop exists
                            # to uphold for every other tamper class.
                            #
                            # gap-registry-80c61329 (2026-08-04): a plain ValueError escaped the
                            # same way -- a JSON integer literal with more than 4300 digits blows
                            # CPython's own int-string conversion digit limit (a real, confirmed
                            # ValueError, not a json.JSONDecodeError subclass), same failure mode
                            # as malformed JSON. Matches app.py's _handle_write, which already
                            # catches ValueError alongside JSONDecodeError/RecursionError for the
                            # identical reason.
                            self._quarantine(f"line {lineno}: invalid JSON ({exc})")
                            return
                        if not isinstance(row, dict):
                            # gap-scan 2026-08-04: a syntactically valid but non-object JSON value
                            # (e.g. the line "null" or "[1,2,3]") passed json.loads() above, then
                            # row["seq"] below raised TypeError -- NOT KeyError -- escaping the next
                            # try uncaught. Reject the shape before ever subscripting it.
                            self._quarantine(
                                f"line {lineno}: invalid JSON row shape "
                                f"(expected object, got {type(row).__name__})"
                            )
                            return
                        try:
                            seq = row["seq"]
                            received_at = row["received_at"]
                            rid = row["record_id"]
                            prev_hash = row["prev_hash"]
                            entry_hash = row["entry_hash"]
                            record = row["record"]
                        except KeyError as exc:
                            self._quarantine(f"line {lineno}: missing field {exc}")
                            return
                        # gap-scan 2026-08-04: bool is an int subclass in Python (False == 0, True ==
                        # 1), so a JSON `"seq": false` line satisfied `seq != len(links)` for the
                        # first entry (False != 0 is False) without ever being rejected -- the
                        # resulting ChainLink then carries a bool where every caller expects a real
                        # int (e.g. GET /records/<id>'s `X-Registry-Seq` header would render the
                        # literal string "False", not "0"). Same isinstance(int)-excluding-bool
                        # pattern already applied to checkpoint.seq and gossip's observed_seq
                        # tonight -- reject the type explicitly rather than relying on a numeric
                        # comparison that bools silently pass.
                        if not isinstance(seq, int) or isinstance(seq, bool):
                            self._quarantine(f"line {lineno}: seq is not a valid integer (seq={seq!r})")
                            return
                        # gap-scan 2026-08-04 (gap-registry-9663e905): the comment two blocks below
                        # ("N1 ... RAISES on ... non-str received_at") describes intent that
                        # assert_jcs_safe() doesn't actually enforce -- it accepts any in-range int
                        # or bool just as readily as a str, so a non-str received_at is NOT rejected
                        # by canonicalization. In practice a type-tampered received_at still gets
                        # caught a few lines down by the entry_hash mismatch (a JCS int serializes
                        # differently from the JCS string the hash was originally computed over), so
                        # this isn't a live silent-corruption path -- but relying on an indirect hash
                        # mismatch to enforce a type the log format's own on-disk contract already
                        # documents (`received_at: iso8601-utc-micros-Z`, header comment above) is
                        # fragile and gives a confusing "chain break" reason instead of the real one.
                        # Reject the type explicitly, same as seq just above.
                        if not isinstance(received_at, str):
                            self._quarantine(
                                f"line {lineno}: received_at is not a string (received_at={received_at!r})"
                            )
                            return
                        # gap-scan 2026-08-04 (gap-registry-80ea274b): the isinstance(str) check just
                        # above closes the TYPE gap, but any string at all -- "not-a-timestamp",
                        # ""  -- still passed as a type-correct-but-garbage received_at, with the
                        # same "caught only indirectly by entry_hash mismatch, if at all" fragility
                        # gap-registry-9663e905 already flagged for the type case. append() (the
                        # only legitimate writer) always produces canonical.canonical_occurred_at()'s
                        # exact iso8601-utc-micros-Z form, so requiring that same round-trip here
                        # (parse then re-render, must equal the original) accepts every real value
                        # and rejects both unparseable garbage and near-miss formats (e.g. a valid
                        # ISO date missing microseconds) that the doc comment's format contract
                        # above doesn't actually allow.
                        try:
                            canonical_form_ok = canonical.canonical_occurred_at(received_at) == received_at
                        except (ValueError, TypeError):
                            canonical_form_ok = False
                        if not canonical_form_ok:
                            self._quarantine(
                                f"line {lineno}: received_at is not a valid iso8601-utc-micros-Z "
                                f"timestamp (received_at={received_at!r})"
                            )
                            return
                        if seq != len(links) or prev_hash != prev:
                            self._quarantine(f"line {lineno}: seq/prev_hash out of order (seq={seq!r})")
                            return
                        # N1 (audit fix): _entry_hash / record_id below run canonical_bytes → assert_jcs_safe,
                        # which RAISES on JCS-unsafe stored data (float/NaN/astral key / non-str received_at).
                        # On a tampered on-disk log that must QUARANTINE (fail-closed, keep the worker up
                        # serving 'degraded'), never escape load() as an uncaught 500 that stops boot entirely.
                        try:
                            expected_hash = _entry_hash(prev, _entry_payload(seq, received_at, rid))
                            content_id = canonical.record_id(record)
                        except Exception as exc:
                            self._quarantine(f"line {lineno}: uncanonicalizable/JCS-unsafe stored data ({exc})")
                            return
                        if expected_hash != entry_hash:
                            self._quarantine(f"line {lineno}: chain break -- entry_hash mismatch at seq={seq}")
                            return
                        # Defense in depth: the chain above only binds {seq,received_at,record_id} -- it says
                        # nothing about whether the persisted `record` blob still matches record_id. record_id
                        # commits to full content, so re-deriving it here closes the swap-the-body-leave-the-chain gap.
                        if content_id != rid:
                            self._quarantine(f"line {lineno}: stored record content does not match its record_id")
                            return
                        # gap-scan 2026-08-04: append()'s own idempotency check (below) means a duplicate
                        # record_id can never reach disk via the live write path -- but load() replays
                        # whatever IS on disk, and every other tamper class in this loop (chain break,
                        # content/id mismatch, out-of-order seq) already quarantines rather than silently
                        # collapsing. A repeated rid must be treated the same way: two links but ONE
                        # dict entry would desync _records/_links_by_id/_issuer_counts (undercounts,
                        # bypasses the per-DID cap) from _links (which the Merkle tree is built over).
                        if rid in records:
                            self._quarantine(f"line {lineno}: duplicate record_id {rid}")
                            return
                        links.append(ChainLink(seq, received_at, rid, prev_hash, entry_hash))
                        records[rid] = record
                        prev = entry_hash
            except OSError as exc:
                self._quarantine(f"error reading log file: {exc}")
                return
            self._links = links
            self._leaf_hash_cache = [merkle.leaf_hash(self._leaf_bytes(l)) for l in links]
            self._records = records
            # Rebuild the O(1) indexes from the freshly-replayed chain (F3b get_entry, F6b per-issuer
            # lifetime count). Built here once at boot; maintained incrementally in append().
            self._links_by_id = {link.record_id: link for link in links}
            self._issuer_counts = {}
            for rec in records.values():
                iss = rec.get("issuer")
                if isinstance(iss, str):
                    self._issuer_counts[iss] = self._issuer_counts.get(iss, 0) + 1

        self._load_last_checkpoint()
        if not self.quarantined:
            # Skip if the internal chain-hash replay above already quarantined -- self._links is
            # already [] in that case, and re-running this would just overwrite the FIRST (more
            # specific) quarantine_reason with a less useful "log has 0 entries but a checkpoint
            # claims more" message.
            self._verify_checkpoint_reconciles_with_chain()
        if not self.quarantined:
            # F6a recovery counterpart (audit MEDIUM): _quarantine() flips the file to 0o400. Once an
            # operator repairs the content and restarts, a CLEAN replay reaches here -- restore 0o600
            # so the first real append doesn't fail with a permission error against a log we just
            # re-verified as healthy. Guarded on `not quarantined` so a still-corrupt log stays
            # locked. Fail-safe: swallow chmod/stat errors -- recovery must never itself raise.
            try:
                if self.path.exists() and not os.access(self.path, os.W_OK):
                    os.chmod(self.path, 0o600)
            except OSError:
                pass

    def _quarantine(self, reason: str) -> None:
        self._links = []
        self._leaf_hash_cache = []
        self._records = {}
        self._links_by_id = {}
        self._issuer_counts = {}
        self.quarantined = True
        self.quarantine_reason = reason
        # F6a, defense-in-depth: a quarantined log FAILED replay verification (tampering/corruption
        # detected). Flip its on-disk file to read-only so nothing -- a bug here or another process --
        # can append to a log already flagged compromised, until a human inspects + repairs (repair:
        # chmod +w, fix the file, restart). append() already raises LogQuarantinedError in-process;
        # this closes the filesystem layer too. Fail-safe: a chmod error (file gone / perms) is
        # swallowed -- quarantine must never itself raise.
        try:
            if self.path.exists():
                os.chmod(self.path, 0o400)
        except OSError:
            pass

    @staticmethod
    def _parse_checkpoint_line(line: str) -> dict | None:
        """Parse+validate ONE checkpoints.jsonl line; returns the checkpoint dict if well-formed,
        None on ANY corruption (bad JSON, non-object, missing keys, malformed seq/head). This is
        the single per-line gate _load_last_checkpoint() applies while walking the file -- see
        that method's docstring comment for why corruption is scoped to the line, not the file."""
        try:
            parsed = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError):
            # RecursionError: valid-but-pathologically-nested JSON (e.g. deeply nested arrays)
            # blows Python's parser recursion limit -- same failure mode as malformed JSON.
            # ValueError (gap-registry-80c61329): an oversized integer literal (>4300 digits)
            # blows CPython's own int-string conversion digit limit -- same failure mode.
            return None
        # A valid-JSON-but-non-object value (e.g. a stray `42`, `"oops"`, or `[1,2,3]` line), a
        # dict missing required keys, or a dict with a malformed seq/head value are all the same
        # class of "this LINE is corrupt" -- _CHECKPOINT_REQUIRED_KEYS is the minimal shape both
        # _checkpoint_reconciles_with_chain (seq, head) and _checkpoint_signature_valid (+ ts,
        # wallet_signature, wallet_pubkey) unconditionally subscript -- tree_head/tree_signature
        # are deliberately NOT required here (checkpoint()'s own docstring: older checkpoints
        # predate those two fields and must still verify).
        if (
            isinstance(parsed, dict)
            and _CHECKPOINT_REQUIRED_KEYS.issubset(parsed.keys())
            and isinstance(parsed.get("seq"), int)
            and not isinstance(parsed.get("seq"), bool)
            and parsed.get("seq") >= 0
            and isinstance(parsed.get("head"), str)
        ):
            return parsed
        return None

    def _load_last_checkpoint(self) -> None:
        self._last_root = None
        if not self.checkpoints_path.exists():
            return
        # gap-scan 2026-08-04 (gap-registry-c73c6ef7): open() outside any OSError handler.
        try:
            fh = self.checkpoints_path.open("rb")
        except OSError:
            self._last_root = None
            return
        # gap-scan 2026-08-04 (gap-registry-e08e64c8): iteration/close outside any OSError handler
        # -- a read() failing mid-file, or the context manager's own __exit__ raising, would
        # otherwise escape uncaught.
        lines: list[str] = []
        try:
            with fh:
                for raw_bytes in fh:
                    try:
                        line = raw_bytes.decode("utf-8").strip()
                    except UnicodeDecodeError:
                        # gap-scan 2026-08-04 (gap-registry-d7bf64e3), approved by Preacher via
                        # Telegram card (q14-checkpoint-corrupt-tail): a bad-UTF-8 line used to
                        # blank _last_root for the WHOLE FILE, discarding every earlier valid,
                        # wallet-signed checkpoint. Skip just this line instead -- same
                        # fail-closed policy (a corrupt line is never trusted), narrower blast
                        # radius (an earlier good line still gets a chance below).
                        continue
                    if line:
                        lines.append(line)
        except OSError:
            self._last_root = None
            return
        # Walk backward from the newest line, trusting the first one that parses+validates AND is
        # actually wallet-signed. Every single-line corruption class (bad JSON, wrong shape,
        # malformed field values, and -- gap-registry-191378f0, 2026-08-05 -- a shape-valid line
        # whose signature doesn't verify) is fail-closed -- skipped, never trusted; only the scope
        # of "give up" narrowed from "the whole file" to "just that one bad line". This closes the
        # gap where a checkpointer crash mid-write (or tampering aimed at erasing the newest
        # checkpoint) silently fell back to "no known root," which lets boot-time rollback
        # detection do nothing at all (see _verify_checkpoint_reconciles_with_chain's docstring).
        # The signature check belongs HERE, not just downstream in root()/_verify_..., because a
        # shape-valid-but-unsigned newest line must not be allowed to SHADOW a real, older,
        # genuinely-signed checkpoint one line back -- exactly the same "walk past one bad line to
        # the real one" principle test_checkpoint_corrupt_tail_recovery.py already covers for shape
        # corruption, extended to cover signature invalidity too.
        for line in reversed(lines):
            parsed = self._parse_checkpoint_line(line)
            if parsed is not None and self._checkpoint_signature_valid(parsed):
                self._last_root = parsed
                return

    def _checkpoint_reconciles_with_chain(self, checkpoint: dict) -> tuple[bool, str | None]:
        """Pure predicate (no side effects): does `checkpoint`'s {seq, head} claim reconcile with
        the CURRENT in-memory chain? Returns (True, None) on agreement, (False, reason) on any
        contradiction. O(1) in chain length -- it indexes exactly one link, never re-walks the
        whole chain. This is the single shared implementation of the "does this signed {seq,head}
        actually match the entries we hold?" rule, used both at boot (
        _verify_checkpoint_reconciles_with_chain -> quarantine on False) and on every read
        (root() -> serve None on False); see _verify_...'s docstring for the full threat model."""
        try:
            checkpoint_seq = checkpoint["seq"]
            checkpoint_head = checkpoint["head"]
        except (KeyError, TypeError):
            return False, f"checkpoint is malformed (missing seq/head): {checkpoint!r}"
        if not isinstance(checkpoint_seq, int) or isinstance(checkpoint_seq, bool) or checkpoint_seq < 0:
            return False, f"checkpoint.seq is not a valid non-negative integer: {checkpoint_seq!r}"
        if checkpoint_seq == 0:
            # seq=0 means "signed while the chain was empty" -- there is no links[-1] to index
            # (and Python's negative-index wraparound would silently check the wrong entry if we
            # tried checkpoint_seq - 1 == -1 below), so this is checked directly against GENESIS.
            if checkpoint_head != GENESIS:
                return False, "checkpoint claims seq=0 (empty chain) but head != GENESIS"
            return True, None
        if self.seq_len < checkpoint_seq:
            return False, (
                f"log has only {self.seq_len} entries but a published checkpoint claims seq="
                f"{checkpoint_seq} existed -- log was truncated or rolled back after that "
                "checkpoint was signed"
            )
        replayed_head_at_checkpoint = self._links[checkpoint_seq - 1].entry_hash
        if replayed_head_at_checkpoint != checkpoint_head:
            return False, (
                f"replayed entry_hash at seq={checkpoint_seq - 1} does not match the published "
                "checkpoint's head -- log contents diverge from a wallet-signed root"
            )
        # Merkle addition: same reconciliation for tree_head, when the checkpoint carries one (any
        # checkpoint written after this feature shipped will). A checkpoint predating this feature
        # has no tree_head field -- skip, exactly as _checkpoint_signature_valid does, so old
        # checkpoints keep reconciling exactly as they always did.
        checkpoint_tree_head = checkpoint.get("tree_head")
        if checkpoint_tree_head is not None:
            replayed_tree_head = self.tree_head(checkpoint_seq)
            if replayed_tree_head != checkpoint_tree_head:
                return False, (
                    f"replayed tree_head at size={checkpoint_seq} does not match the published "
                    "checkpoint's tree_head -- log contents diverge from a wallet-signed root"
                )
        return True, None

    def _verify_checkpoint_reconciles_with_chain(self) -> None:
        """Audit fix F5(a), fail-closed: a published wallet-signed checkpoint is a public claim
        that "the seq-th entry appended was exactly `head`". If the freshly-replayed on-disk chain
        contradicts that claim -- fewer entries than the checkpoint says existed, or the entry at
        that historical position now hashes to something else -- the log has been rolled back or
        had its tail swapped SINCE that root was published. This is exactly the attack a
        checkpoint exists to make detectable; quarantining here is symmetric with the internal
        chain-hash check in load() above (both refuse to silently serve a log that contradicts a
        commitment it already made).

        Boot-time reconciliation runs once, against whatever checkpoint is on disk at load(). A
        checkpoint written AFTER boot by the separate checkpointer process (see module docstring)
        is re-reconciled per call in root() via the same _checkpoint_reconciles_with_chain
        predicate -- that closes the earlier scope gap where root() only re-verified a post-boot
        checkpoint's SIGNATURE (F5b) and not whether its {seq,head} still matched the chain (N2).
        The difference is the failure response: boot QUARANTINES (an on-disk contradiction present
        at startup means the persisted state itself is untrustworthy), root() serves None (a bad
        post-boot checkpoint from another process must not brick record-serving on this instance).
        """
        checkpoint = self._last_root
        if checkpoint is None:
            return  # nothing published yet -- nothing to reconcile against
        # gap-registry-79908321 (2026-08-05): the ONLY current call site (load(), guarded by
        # `if not self.quarantined:`) already prevents this from ever running against an
        # already-quarantined log -- so this guard changes no observed behavior today. Kept
        # anyway, same cheap defense-in-depth posture as the signature re-check just below: if a
        # future edit ever calls this method from a second, unguarded call site, it must not
        # overwrite a more specific EARLIER quarantine reason with this method's more generic one.
        if self.quarantined:
            return
        # gap-scan 2026-08-04 (gap-registry-dd22a47c), UPDATED gap-registry-191378f0 (2026-08-05):
        # _load_last_checkpoint()'s trust gate now checks BOTH shape (right keys, right types) AND
        # signature (self._checkpoint_signature_valid()) before ever setting self._last_root -- see
        # that method's own comment. So the signature check just below is now redundant with the
        # walk-back's own gate in the normal case; kept anyway as cheap defense-in-depth (same
        # "verify independently at every layer" posture root() already uses for its own
        # post-load() re-checks) and because it's what makes the ORIGINAL dd22a47c fix's reasoning
        # still hold even if _load_last_checkpoint()'s gate is ever weakened by a future edit: an
        # unsigned/forged-but-shape-valid checkpoint's {seq,head} must never be treated as evidence
        # worth quarantining over -- that would let anyone with mere file-write access to
        # checkpoints.jsonl (a far lower bar than the wallet's private key) DoS the whole registry.
        # NOTE: deliberately does NOT reset self._last_root -- root() never reads the post-load()
        # value anyway (it re-derives everything fresh every call, including its OWN independent
        # signature check), so _last_root keeps meaning exactly what _load_last_checkpoint() left
        # it as: "shape-valid AND signature-valid content found on disk" as of 191378f0 (the
        # module-level walk-back gate is now the primary check; this was the ONLY check pre-fix).
        # gap-registry-626178d3 (2026-08-05): spelling out the control flow explicitly -- a
        # signature-invalid checkpoint returns HERE, before _checkpoint_reconciles_with_chain()
        # or _quarantine() ever run. Same "not worth quarantining over" reasoning as the comment
        # above, restated as plain control flow so it doesn't require re-deriving from the WHY.
        if not self._checkpoint_signature_valid(checkpoint):
            return
        ok, reason = self._checkpoint_reconciles_with_chain(checkpoint)
        if not ok:
            self._quarantine(reason or "checkpoint does not reconcile with the replayed chain")

    def _checkpoint_signature_valid(self, checkpoint: dict) -> bool:
        """Verify checkpoint.wallet_signature over canonical.canonical_bytes({seq,head,ts}) against
        this instance's PINNED self._wallet_pubkey_hex (production: always CHECKOUT_WALLET_PUBKEY_HEX,
        the module-level constant above; tests may inject a throwaway keypair -- see __init__) --
        the exact inverse of what checkpoint() signs, below. Same cryptography/OpenSSL-backed
        ed25519 verify path as canonical.verify_record() (see that module's comment on the
        ed25519-dalek verify_strict caveat, which applies here too). Shared by checkpoint() (F10:
        verify our OWN callback's output before persisting) and root() (F5: verify what's on disk
        before serving it) so this logic lives in exactly one place. Fails closed (returns False) on
        ANY malformed input rather than raising -- callers treat "not valid" and "couldn't even
        check" identically, on purpose.

        Audit fix F-B (MEDIUM, 2026-07-18): this USED TO verify wallet_signature against
        checkpoint["wallet_pubkey"] -- a key read out of the SAME JSON payload being verified. That
        is self-referential, not authentication: a forged/tampered checkpoints.jsonl line signed
        with an attacker-generated keypair, with that attacker's own pubkey embedded as
        wallet_pubkey, would verify cleanly (the signature really does match the embedded key -- it
        just proves nothing about who the signer actually is). Pinning to self._wallet_pubkey_hex
        means a checkpoint can only ever pass if it was signed by the ONE key this instance actually
        trusts, regardless of what wallet_pubkey the payload itself claims. The payload's own
        wallet_pubkey field is still checked first (fast, legible failure -- "doesn't even claim the
        right key") but the actual cryptographic verify() call below always uses the pinned value,
        never the payload's, so a mismatched-but-still-declared-correct field can't be used to
        smuggle a different key past the check. An instance method (not @staticmethod, as before)
        purely so it can reach self._wallet_pubkey_hex; every call site was already `self.`-qualified
        except two direct test call sites, updated alongside this change.
        """
        try:
            seq = checkpoint["seq"]
            head = checkpoint["head"]
            ts = checkpoint["ts"]
            wallet_signature = checkpoint["wallet_signature"]
            wallet_pubkey = checkpoint["wallet_pubkey"]
        except (KeyError, TypeError):
            return False
        if not isinstance(wallet_signature, str) or not isinstance(wallet_pubkey, str):
            return False
        if wallet_pubkey.strip().lower() != self._wallet_pubkey_hex:
            return False
        try:
            payload_bytes = canonical.canonical_bytes({"seq": seq, "head": head, "ts": ts})
            pub_raw = bytes.fromhex(self._wallet_pubkey_hex)  # pinned, never the payload's claim
            sig_raw = bytes.fromhex(wallet_signature)
            if len(pub_raw) != 32 or len(sig_raw) != 64:
                return False
            Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, payload_bytes)
        except InvalidSignature:
            return False
        except Exception:  # noqa: BLE001 -- same posture as canonical.py's verify_record() comment
            # ("malformed key bytes etc: fail closed, never raise"): a checkpoint dict can come
            # straight off disk (root()) or from wallet-controlled input we don't fully trust
            # (checkpoint()), so ANY failure mode here -- bad hex, wrong-shape point, a backend
            # error from a genuinely malformed key -- must resolve to "not valid", never an
            # uncaught exception escaping this method.
            return False
        # Merkle addition (additive, backward compatible): if this checkpoint ALSO carries a
        # tree_head/tree_signature pair (every checkpoint written after this feature shipped will),
        # verify that second signature too -- same pinned pubkey, same fail-closed posture, just a
        # different signed payload ({seq,tree_head,ts}). A checkpoint written BEFORE this feature
        # existed has no tree_head field at all; `checkpoint.get` below returns None for both and
        # the whole block is skipped, so old checkpoints keep verifying exactly as they always did
        # -- this can only make an ALREADY-valid checkpoint fail (if a tree signature is present but
        # wrong/tampered), never make an invalid one pass.
        tree_head_val = checkpoint.get("tree_head")
        tree_signature = checkpoint.get("tree_signature")
        if tree_head_val is not None or tree_signature is not None:
            if not isinstance(tree_head_val, str) or not isinstance(tree_signature, str):
                return False
            try:
                tree_payload = canonical.canonical_bytes({"seq": seq, "tree_head": tree_head_val, "ts": ts})
                tree_sig_raw = bytes.fromhex(tree_signature)
                if len(tree_sig_raw) != 64:
                    return False
                Ed25519PublicKey.from_public_bytes(pub_raw).verify(tree_sig_raw, tree_payload)
            except InvalidSignature:
                return False
            except Exception:  # noqa: BLE001 -- same fail-closed posture as the block above
                return False
        return True

    # --- writes -----------------------------------------------------------------------------------

    def append(self, record: dict) -> dict:
        # F-E (audit LOW, 2026-07-18): no lock here -- safe ONLY because registry.service's gunicorn
        # ExecStart hardcodes `--workers 1` (verified: ~/.config/systemd/user/registry.service, not
        # an env var or config file that could silently drift to multi-worker), so this process is
        # the sole writer to self._links/_records/self.path by construction. Confirmed enforced, no
        # code change needed here beyond this note.
        if self.quarantined:
            raise LogQuarantinedError(self.quarantine_reason or "log is quarantined")
        rid = record.get("id")
        if not isinstance(rid, str) or canonical.record_id(record) != rid:
            # Defense in depth: append() must never trust a caller's claim that a record is
            # self-consistent, even though app.py already runs verify_record() upstream -- a
            # future caller of this module that skips that step must not be able to poison the
            # tamper-evident chain with content whose id doesn't match its own bytes.
            raise ValueError("record id does not match sha256(JCS(record minus id/proof)) -- refusing to log")

        existing = self._records.get(rid)
        if existing is not None:
            # Idempotent at the log layer too (defense in depth -- app.py already checks this
            # before calling append(), but a future caller that skips that check must not be able
            # to create two chain entries for identical content, which would violate SS7's
            # "duplicate id is idempotent, no amplification" guarantee even though the hash chain
            # itself would still verify fine either way).
            entry = self.get_entry(rid)
            return {"id": rid, "seq": entry.seq, "head": entry.entry_hash}

        seq = self.seq_len
        prev_hash = self.head
        received_at = canonical.canonical_occurred_at(datetime.now(timezone.utc))
        entry_hash = _entry_hash(prev_hash, _entry_payload(seq, received_at, rid))
        line = {
            "seq": seq,
            "received_at": received_at,
            "record_id": rid,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "record": record,
        }
        try:
            self._append_jsonl(self.path, line)
        except OSError as exc:
            # gap-scan 2026-08-04 (gap-registry-95894028): a durable-write failure here (fsync
            # error, disk full mid-write, etc.) used to just propagate the raw OSError, leaving
            # in-memory state (_links/_records/seq_len) UNCHANGED -- but disk state is now
            # UNCERTAIN (the write may have partially landed). The process kept running as if
            # nothing happened, and its very next append() would reuse the same seq/prev_hash,
            # risking a duplicate-seq line that only gets caught (via quarantine) on the NEXT
            # reload -- not now, while this process keeps serving reads against state that may
            # already have silently diverged from disk. Self-quarantine immediately instead:
            # append()'s own quarantined-check at the top of this method then refuses every
            # future append on this process, and app.py's existing LogQuarantinedError handler
            # already turns this into a clean 503 instead of a raw 500 for THIS caller too.
            self._quarantine(f"append failed durably writing entry (seq={seq}): {exc}")
            raise LogQuarantinedError(self.quarantine_reason) from exc
        link = ChainLink(seq, received_at, rid, prev_hash, entry_hash)
        self._links.append(link)
        self._leaf_hash_cache.append(merkle.leaf_hash(self._leaf_bytes(link)))
        # gap-registry-ffb72f90 (2026-08-05): storing the caller's own dict object here (not a
        # copy) means a caller that retains a reference and mutates it after append() returns
        # would silently corrupt every future get_record()/iter_records() read -- the record_id
        # check above and the durable JSONL write already happened against the ORIGINAL content,
        # so the in-memory cache would drift from both disk and its own id/hash-chain entry.
        # Every actual caller today (app.py's _handle_write) only ever passes a short-lived
        # per-request local that's never touched again, so this isn't live-exploitable in the
        # current call graph -- but this module's own append() already treats "a future caller
        # that doesn't follow today's exact discipline" as a real threat model (see the id/proof
        # checks above), so a defensive copy here is the same posture, applied consistently.
        self._records[rid] = copy.deepcopy(record)
        self._links_by_id[rid] = link                                   # F3b: keep get_entry O(1)
        issuer = record.get("issuer")
        if isinstance(issuer, str):
            self._issuer_counts[issuer] = self._issuer_counts.get(issuer, 0) + 1   # F6b lifetime count
        return {"id": rid, "seq": seq, "head": entry_hash}

    def checkpoint(self, sign_root: Callable[[bytes], str], wallet_pubkey: str) -> dict:
        """Sign {seq, head, ts} with the caller-supplied callback and persist it as the new
        published root. wallet_pubkey is public material (safe to pass as a plain string, unlike
        the seed, which never enters this module) -- needed purely so root() can hand back a
        self-describing {seq,head,ts,wallet_signature,wallet_pubkey} object per SS6.

        Merkle addition: ALSO computes and signs tree_head (RFC 6962 MTH over the same entries) as
        a second, independent claim {seq,tree_head,ts} -> tree_signature, using the SAME sign_root
        callback (same operator key, same non-custodial boundary -- this module still never reads
        a seed). The legacy `head`/`wallet_signature` computation above is completely untouched;
        tree_head/tree_signature are pure ADDITIONS to the persisted entry, so every checkpoint
        already published before this feature shipped keeps verifying exactly as before (see
        _checkpoint_signature_valid's docstring for why old checkpoints, missing these two fields,
        skip the new check rather than failing it)."""
        ts = canonical.canonical_occurred_at(datetime.now(timezone.utc))
        payload = {"seq": self.seq_len, "head": self.head, "ts": ts}
        payload_bytes = canonical.canonical_bytes(payload)
        wallet_signature = sign_root(payload_bytes)
        if not isinstance(wallet_signature, str) or not wallet_signature:
            # Fail closed: a callback returning garbage must not silently become a "verified"
            # root -- better to blow up here than publish an unsigned/garbage checkpoint.
            raise ValueError("sign_root callback must return a non-empty hex signature string")
        tree_head_hex = self.tree_head()
        tree_payload_bytes = canonical.canonical_bytes({"seq": self.seq_len, "tree_head": tree_head_hex, "ts": ts})
        tree_signature = sign_root(tree_payload_bytes)
        if not isinstance(tree_signature, str) or not tree_signature:
            raise ValueError("sign_root callback must return a non-empty hex signature string (tree_head)")
        entry = {
            **payload,
            "wallet_signature": wallet_signature,
            "wallet_pubkey": wallet_pubkey,
            "tree_head": tree_head_hex,
            "tree_signature": tree_signature,
        }
        # Audit fix F10, fail-closed: verify the callback's OWN output before trusting it. A
        # checkpointer with a key-loading bug, a mismatched wallet_pubkey, or a signer that
        # returns right-shaped-but-wrong bytes must never get to publish a checkpoint that only
        # fails verification later -- in someone else's root() call or a third party's offline
        # check. Raise here, at the one process that's supposed to be authoritative, instead of
        # persisting a garbage root that silently poisons every future GET /log/root until a
        # human notices.
        if not self._checkpoint_signature_valid(entry):
            raise ValueError(
                "sign_root callback produced a signature that does not verify against "
                "wallet_pubkey -- refusing to persist checkpoint"
            )
        self._append_jsonl(self.checkpoints_path, entry)
        self._last_root = entry
        return dict(entry)

    @staticmethod
    def _append_jsonl(path: Path, obj: dict) -> None:
        is_new = not path.exists()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, sort_keys=True, ensure_ascii=False))
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        if is_new:
            # 0600: least-privilege at the filesystem layer even though the CONTENT is served
            # publicly over HTTP -- the API is the controlled read path, direct disk access by
            # another local user/process is not (same posture as Fifty50's signing-key file).
            os.chmod(path, 0o600)

    # --- reads ------------------------------------------------------------------------------------

    def get_record(self, rid: str) -> dict | None:
        return self._records.get(rid)

    def get_entry(self, rid: str) -> ChainLink | None:
        return self._links_by_id.get(rid)   # F3b: O(1) index lookup (was an O(n) scan of self._links)

    def issuer_record_count(self, issuer: str) -> int:
        """F6b: lifetime count of records whose issuer == this DID, O(1) from the maintained index.
        Lets app.py enforce PER_DID_LIFETIME_RECORD_CAP at append time without an O(n) walk (the
        O(n) walk in app.identity_state.record_count is for the API response, not the hot gate)."""
        return self._issuer_counts.get(issuer, 0)

    def iter_records(self) -> Iterator[tuple[ChainLink, dict]]:
        """Append order (oldest first) -- the order the chain itself commits to."""
        for link in self._links:
            yield link, self._records[link.record_id]

    def entries(self, start: int = 0, stop: int | None = None) -> list[dict]:
        """Chain-link dicts (no full record bodies) for GET /log range reads."""
        window = self._links[start:stop] if stop is not None else self._links[start:]
        return [asdict(link) for link in window]

    # --- merkle tree (consistency + inclusion proofs, additive to the hash chain above) -----------
    #
    # The hash chain above (entry_hash/prev_hash) commits to ORDER the same way a blockchain does,
    # but proving "the log at size M is a valid extension of the log at size N" from it means
    # replaying every entry N..M -- O(n). RFC 6962's Merkle tree makes that proof O(log n). This
    # section computes a SEPARATE root (`tree_head`) over the exact same ordered entries the chain
    # already covers (one leaf per ChainLink, same {seq,received_at,record_id} payload the chain
    # hashes), published ALONGSIDE (never instead of) the existing `head` -- see checkpoint() below
    # for how the two co-exist without touching any already-published checkpoint's signed fields.

    def _leaf_bytes(self, link: ChainLink) -> bytes:
        """The canonical bytes a Merkle leaf commits to for one entry -- the SAME payload the hash
        chain itself hashes (_entry_payload), so the tree and the chain are two independent proofs
        about the identical underlying sequence, not two different claims."""
        return canonical.canonical_bytes(_entry_payload(link.seq, link.received_at, link.record_id))

    def _leaves(self) -> list[bytes]:
        """Pre-leaf-hashed (merkle.leaf_hash applied) list for every entry currently held, oldest
        first -- merkle.tree_head/consistency_proof/inclusion_proof all index into this by
        position, which is exactly `seq` since links are append-order by construction.
        `_leaf_hash_cache` is maintained incrementally (see its own comment in __init__) rather
        than recomputed here on every call."""
        assert len(self._leaf_hash_cache) == len(self._links), (
            f"_leaf_hash_cache desynced from _links: {len(self._leaf_hash_cache)} != "
            f"{len(self._links)} -- a _links mutation site is missing the matching cache update"
        )
        return self._leaf_hash_cache

    def tree_head(self, size: int | None = None) -> str:
        """Hex MTH over the first `size` entries (default: the whole log, i.e. seq_len)."""
        n = self.seq_len if size is None else size
        return merkle.tree_head(self._leaves(), n).hex()

    def consistency_proof(self, first: int, second: int) -> list[str]:
        """Hex proof that tree_head(second) is a valid append-only extension of tree_head(first).
        Raises merkle.MerkleError (via merkle.consistency_proof) on an out-of-range request -- the
        API layer turns that into a 400, not a 500 (bad input, not a server fault)."""
        return [h.hex() for h in merkle.consistency_proof(self._leaves(), first, second)]

    def inclusion_proof(self, leaf_index: int, tree_size: int) -> list[str]:
        """Hex proof that the entry at `leaf_index` (== its seq) is included in tree_head(tree_size)."""
        return [h.hex() for h in merkle.inclusion_proof(self._leaves(), leaf_index, tree_size)]

    def inclusion_proof_for_record(self, record_id: str, tree_size: int | None = None) -> dict | None:
        """Convenience wrapper: look a record up by id (F3b O(1) index), default tree_size to the
        current log length. Returns None if the record isn't known OR tree_size predates it (can't
        prove inclusion in a tree that didn't contain this entry yet) -- callers distinguish
        "not found" from "bad request" themselves; this stays a pure None on either."""
        link = self.get_entry(record_id)
        if link is None:
            return None
        n = self.seq_len if tree_size is None else tree_size
        if link.seq >= n:
            return None
        return {
            "record_id": record_id,
            "seq": link.seq,
            "tree_size": n,
            # gap-scan 2026-08-04 (gap-registry-b1e43bbf): this used to call merkle.leaf_hash()
            # directly instead of reading from _leaf_hash_cache (added same session, commit
            # 69d2909) -- mathematically identical result (leaf_hash is a pure function of
            # _leaf_bytes(link)), just an unnecessary re-hash this cache exists to avoid.
            "leaf_hash": self._leaves()[link.seq].hex(),
            "proof": self.inclusion_proof(link.seq, n),
        }

    def root(self) -> dict | None:
        # Re-read on every call rather than trusting the in-memory cache from boot/last
        # checkpoint(): the checkpointer cron (design doc SS8) is expected to run as a SEPARATE
        # process from the API service, appending to the same checkpoints.jsonl -- an API worker
        # that only checked its boot-time snapshot would serve a stale root forever between
        # restarts. The file is tiny (one JSON line per ~15 min), so re-reading it per call is
        # cheap at this scale (design doc's explicit "read-mostly, single-process" posture).
        # gap-scan 2026-08-04 (gap-registry-226f79b2): root() itself didn't check self.quarantined
        # -- app.py's ONLY caller (get_log_root) already gates on _quarantine_problem() before
        # ever calling this (grep-verified: root() has exactly one production call site), so this
        # is currently unreachable via the real API, not an active gap. Checking it here too is
        # cheap, zero-risk defense-in-depth against a future caller that forgets that HTTP-level
        # gate -- a quarantined log's checkpoint (even a genuinely-signed seq=0/head=GENESIS one,
        # which reconciles trivially against the emptied post-quarantine indexes without ever
        # examining them) must never be served as if the log were healthy.
        if self.quarantined:
            return None
        self._load_last_checkpoint()
        if self._last_root is None:
            return None
        if not self._checkpoint_signature_valid(self._last_root):
            # Audit fix F5(b), fail-closed: a checkpoint whose signature doesn't verify is exactly
            # as untrustworthy as no checkpoint at all -- arguably worse, since silently serving it
            # hands callers a {seq,head,...} claim that LOOKS wallet-signed but isn't actually
            # backed by the wallet's key (a tampered checkpoints.jsonl, or a non-compliant external
            # writer -- checkpoint() itself can no longer produce one of these post-F10, so this
            # path is specifically the "tampered after the fact" / "someone else wrote to this
            # file" case). Treat it the same as "nothing published yet" rather than inventing a
            # third response shape for "published but bogus".
            return None
        # Fast-follow N2, fail-closed: re-reconcile the freshly-read checkpoint against the
        # in-memory chain before serving it. A checkpoint appended AFTER this process booted (by
        # the separate checkpointer, per module docstring) never passed through load()'s boot-time
        # _verify_checkpoint_reconciles_with_chain, and a VALID wallet signature (checked just
        # above) only proves the wallet signed THIS {seq,head,ts} -- not that {seq,head} matches
        # the entries this single-worker instance actually holds. A buggy/divergent checkpointer,
        # or a tampered checkpoints.jsonl re-signed with a leaked key, could otherwise get root()
        # to hand callers a wallet-signed {seq,head} that contradicts GET /log. Re-run the same
        # O(1) predicate load() uses and treat a mismatch as "no root" (do NOT quarantine: root()
        # is a read path, and a bad checkpoint written by another process must not disable this
        # instance's ability to serve records).
        ok, _reason = self._checkpoint_reconciles_with_chain(self._last_root)
        if not ok:
            return None
        return dict(self._last_root)
