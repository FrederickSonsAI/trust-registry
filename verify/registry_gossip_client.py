#!/usr/bin/env python3
"""Independent split-view / rollback monitor for the Frederick & Sons Trust Registry.

What this is for: a signed root alone proves order+integrity going forward from whoever already
trusts it, but says nothing about whether the log operator showed a DIFFERENT history to someone
else, or quietly rolled back / rewrote the log since the last time you checked. Real Certificate
Transparency "gossip" closes that gap by having independent observers compare notes; this script
IS that independent observer, in miniature -- point it at the registry, run it on a schedule from
ANY machine (ideally not one Frederick & Sons controls), and it will:

  1. Fetch the registry's current signed root (GET /log/root).
  2. If this is the first run, save {seq, tree_head} to --state-file and stop -- nothing to
     compare against yet.
  3. Otherwise, fetch a Merkle consistency proof from the PREVIOUSLY saved {seq,tree_head} up to
     the current one (GET /log/proof/consistency), and verify it LOCALLY, offline, using the
     Merkle-tree code duplicated below (zero imports from the registry's own package -- the whole
     point is not having to trust or install anything of ours to check us).
  4. If verification fails, that is direct, non-repudiable evidence the log has been forked or
     rolled back since you last checked. This script prints a loud warning and exits non-zero --
     wire it into cron + an alerting channel of YOUR choosing; it deliberately doesn't assume one.
  5. Best-effort, ALSO reports the old {seq,tree_head} to the registry's own
     POST /log/gossip/check endpoint, so the operator's own alerting fires too. This is optional
     (--no-report to skip) and never trusted in place of step 3's local verification -- a
     compromised or lying server could return {"consistent": true} regardless of what's actually
     true, which is exactly why step 3 checks the cryptographic proof yourself rather than the
     server's own verdict.

This file is the intentional "twin" of fas_registry_client.py and
verify_registry_record.py -- same non-custodial, zero-trust posture (stdlib only, no
installation, nothing imported from the registry's own package), applied to log CONSISTENCY
instead of individual record signatures. If registry/merkle.py's algorithm ever changes, this
file needs the matching update, same as those two already require of each other (see
registry/tests/test_verifiers_agree.py's role for that pair; there is no automated cross-check
for this file specifically -- run test_merkle.py's exhaustive suite against BOTH copies by hand
if you ever touch either).

Usage:
    python3 registry_gossip_client.py --registry https://frederickandsons.xyz/registry \\
        --state-file ~/.fas-registry-gossip-state.json

Exit codes: 0 = consistent (or first run, nothing to check yet); 1 = INCONSISTENCY DETECTED
(fork/rollback evidence); 2 = couldn't complete the check (network/parse error -- NOT evidence of
anything, just try again).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

# --- Merkle verification (RFC 6962) -- duplicated from registry/merkle.py by design, see the
# module docstring above for why. Only what a gossip client needs: leaf hashing (unused directly
# here but kept for anyone extending this to verify inclusion proofs too) and consistency-proof
# verification. Kept byte-for-byte identical in algorithm to the server-side copy.

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def verify_consistency_proof(
    first: int, second: int, proof: list[bytes], first_root: bytes, second_root: bytes
) -> bool:
    """Identical algorithm to registry/merkle.py's verify_consistency_proof -- see that module's
    docstring for the full derivation/reasoning. Returns False (never raises) on anything
    malformed, exactly like the server-side copy -- gap-scan 2026-08-04: the whole body is wrapped
    in try/except (not just the recursive walk), same fix as the server-side copy, since this is
    called directly on an untrusted HTTP response's `proof` field (run_check() above) and a
    non-list proof previously raised TypeError uncaught at the first==second/first==0 fast paths."""
    try:
        if first < 0 or second < first:
            return False
        if first == second:
            return len(proof) == 0 and first_root == second_root
        if first == 0:
            return len(proof) == 0
        idx = [0]

        def largest_pow2_lt(n: int) -> int:
            k = 1
            while k * 2 < n:
                k *= 2
            return k

        def node_hash(left: bytes, right: bytes) -> bytes:
            return hashlib.sha256(NODE_PREFIX + left + right).digest()

        def recon(m: int, lo: int, hi: int, complete: bool) -> tuple[bytes, bytes]:
            n = hi - lo
            if m == n:
                if complete:
                    return first_root, first_root
                if idx[0] >= len(proof):
                    raise ValueError("proof too short")
                h = proof[idx[0]]; idx[0] += 1
                return h, h
            k = largest_pow2_lt(n)
            if m <= k:
                prefix, full_left = recon(m, lo, lo + k, complete)
                if idx[0] >= len(proof):
                    raise ValueError("proof too short")
                right = proof[idx[0]]; idx[0] += 1
                return prefix, node_hash(full_left, right)
            prefix_right, full_right = recon(m - k, lo + k, hi, False)
            if idx[0] >= len(proof):
                raise ValueError("proof too short")
            left = proof[idx[0]]; idx[0] += 1
            return node_hash(left, prefix_right), node_hash(left, full_right)

        prefix, full = recon(first, 0, second, True)
        return idx[0] == len(proof) and prefix == first_root and full == second_root
    except ValueError:
        return False
    except (TypeError, AttributeError, IndexError, KeyError):
        return False


# --- HTTP -----------------------------------------------------------------------------------

def _get(registry: str, path: str) -> dict:
    url = registry.rstrip("/") + path
    req = urllib.request.Request(url, headers={"User-Agent": "fas-registry-gossip-client/1"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post(registry: str, path: str, body: dict) -> tuple[int, dict]:
    url = registry.rstrip("/") + path
    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "fas-registry-gossip-client/1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8") or "{}")


# --- state file -------------------------------------------------------------------------------

def _load_state(state_file: Path) -> dict | None:
    """None means "genuinely nothing saved yet" (file absent) -- callers treat that as a fresh
    first run. gap-scan 2026-08-04: a file that EXISTS but is corrupt used to also return None,
    silently discarding the last known-good baseline and re-baselining as if nothing had ever been
    observed -- exactly the failure mode this tool exists to catch (an attacker who rolls back the
    log and also corrupts/deletes local monitoring state would previously produce a clean-looking
    'first run', no alarm raised). Now raises so the caller reports it as an error, never a fresh
    start."""
    if not state_file.exists():
        return None
    try:
        return json.loads(state_file.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"state file exists but is unreadable ({exc})") from exc


def _save_state(state_file: Path, seq: int, tree_head: str) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps({"seq": seq, "tree_head": tree_head}))


# --- main check ---------------------------------------------------------------------------------

def run_check(registry: str, state_file: Path, report: bool) -> int:
    try:
        root = _get(registry, "/v1/log/root")
    except (urllib.error.URLError, json.JSONDecodeError, OSError) as exc:
        print(f"COULD NOT REACH REGISTRY ({exc}) -- not evidence of anything, try again", file=sys.stderr)
        return 2
    # gap-scan 2026-08-04: every dict-access/hex-decode below this point now runs inside a
    # try/except returning 2, matching the network-call pattern just above. Before this fix, an
    # uncaught KeyError/TypeError/ValueError here would propagate out of run_check() and exit with
    # Python's default code 1 -- which THIS TOOL'S OWN CONTRACT defines as "inconsistency
    # detected" (fork/rollback evidence). A malformed response is not evidence of tampering; it
    # must never be misreported as some.
    try:
        current_seq = root["seq"]
        current_tree_head = root.get("tree_head")
        if current_tree_head is not None and not isinstance(current_tree_head, str):
            raise TypeError("tree_head is not a string")
    except (KeyError, TypeError) as exc:
        print(f"COULD NOT PARSE REGISTRY ROOT ({exc}) -- try again", file=sys.stderr)
        return 2
    try:
        prior = _load_state(state_file)
    except ValueError as exc:
        print(f"COULD NOT READ SAVED STATE ({exc}) -- a corrupted local state file is not itself "
              "evidence of registry tampering, but it can't be silently discarded either (that "
              "would erase the last known-good baseline and re-baseline as a fresh 'first run' "
              "with no alarm) -- fix or remove the state file yourself, then re-run.",
              file=sys.stderr)
        return 2

    if current_tree_head is None:
        if prior is not None:
            # gap-scan 2026-08-04: a real log never LOSES Merkle support once it has it -- if we
            # previously saved a baseline WITH a tree_head, and the registry now reports none, that
            # is a downgrade/rollback signature, not an honest "nothing to check yet" (which is
            # only true before any tree_head has ever existed).
            print(
                f"REGISTRY LOST ITS tree_head: previously observed seq={prior.get('seq')} with a "
                "real tree_head, now the current root has none. Refusing to treat this as "
                "'nothing to check' -- it looks like a rollback to a pre-upgrade state.",
                file=sys.stderr,
            )
            return 1
        print(
            "registry's current root has no tree_head yet (pre-Merkle-upgrade checkpoint, or "
            "none published) -- nothing to check consistency against yet",
            file=sys.stderr,
        )
        return 0

    if prior is None:
        print(f"first run: saving baseline seq={current_seq} tree_head={current_tree_head[:16]}…")
        _save_state(state_file, current_seq, current_tree_head)
        return 0

    try:
        prior_seq = prior["seq"]
        prior_tree_head = prior["tree_head"]
        if not isinstance(prior_seq, int) or isinstance(prior_seq, bool):
            raise TypeError("saved seq is not an int")
        if not isinstance(prior_tree_head, str):
            raise TypeError("saved tree_head is not a string")
    except (KeyError, TypeError) as exc:
        print(f"COULD NOT PARSE SAVED STATE ({exc}) -- try again", file=sys.stderr)
        return 2
    if prior_seq > current_seq:
        print(
            f"REGISTRY WENT BACKWARDS: previously observed seq={prior_seq}, now reports "
            f"seq={current_seq} -- the log is SMALLER than it was. This alone is evidence of a "
            "rollback; refusing to proceed.",
            file=sys.stderr,
        )
        return 1
    if prior_seq == current_seq:
        if prior_tree_head != current_tree_head:
            print(
                f"REGISTRY TREE_HEAD CHANGED AT THE SAME seq={current_seq}: previously "
                f"{prior_tree_head[:16]}…, now {current_tree_head[:16]}… -- the log claims the "
                "same size but a DIFFERENT history. This is exactly what a split-view/fork looks "
                "like; refusing to proceed.",
                file=sys.stderr,
            )
            return 1
        print(f"consistent: no growth since last check (seq={current_seq})")
        return 0

    try:
        proof_resp = _get(
            registry, f"/v1/log/proof/consistency?first={prior_seq}&second={current_seq}"
        )
    except (urllib.error.URLError, json.JSONDecodeError, OSError) as exc:
        print(f"COULD NOT FETCH CONSISTENCY PROOF ({exc}) -- try again", file=sys.stderr)
        return 2
    try:
        proof = [bytes.fromhex(h) for h in proof_resp["proof"]]
        prior_root_bytes = bytes.fromhex(prior_tree_head)
        current_root_bytes = bytes.fromhex(current_tree_head)
    except (KeyError, TypeError, ValueError) as exc:
        print(f"COULD NOT PARSE CONSISTENCY PROOF ({exc}) -- try again", file=sys.stderr)
        return 2
    ok = verify_consistency_proof(prior_seq, current_seq, proof, prior_root_bytes, current_root_bytes)
    if report:
        try:
            _post(registry, "/v1/log/gossip/check", {"seq": prior_seq, "tree_head": prior_tree_head})
        except (urllib.error.URLError, OSError):
            pass  # best-effort -- the local verification above is what actually matters
    if not ok:
        print(
            f"CONSISTENCY PROOF FAILED to verify: seq {prior_seq} -> {current_seq}. The registry "
            "could not prove the current log is a valid append-only extension of what you "
            "observed last time. This is direct evidence of tampering, a fork, or a rollback -- "
            "do NOT trust this registry's current state until a human investigates.",
            file=sys.stderr,
        )
        return 1

    print(f"consistent: seq {prior_seq} -> {current_seq}, proof verified locally ({len(proof)} hashes)")
    _save_state(state_file, current_seq, current_tree_head)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--registry", default="https://frederickandsons.xyz/registry",
                     help="registry base URL (default: the live F&S Trust Registry)")
    ap.add_argument("--state-file", type=Path,
                     default=Path.home() / ".fas-registry-gossip-state.json",
                     help="where this run's observed {seq,tree_head} is saved for next time")
    ap.add_argument("--no-report", action="store_true",
                     help="skip the best-effort POST to the registry's own /log/gossip/check")
    args = ap.parse_args(argv)
    return run_check(args.registry, args.state_file, report=not args.no_report)


if __name__ == "__main__":
    raise SystemExit(main())
