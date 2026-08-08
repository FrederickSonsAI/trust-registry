#!/usr/bin/env python3
"""End-to-end walkthrough of the Trust Registry core — entirely offline, zero network calls.

Runs the whole trust chain against a throwaway local log so you can read (and step through) exactly
what the live service does, without trusting — or even reaching — any server:

    1. generate an ed25519 identity          -> did:key derived from the public key alone
    2. mine the sybil-resistance PoW stamp    -> pow.py
    3. build + self-sign an identity record   -> canonical JCS bytes, ed25519 signature
    4. build + self-sign a settlement receipt -> the money-adjacent record type
    5. verify both offline                     -> canonical.verify_record (id + sig + issuer binding)
    6. append them to a local hash-chained log -> log.RegistryLog (tamper-evident, append-only)
    7. prove one record's inclusion            -> RFC 6962 Merkle inclusion proof, verified offline
    8. prove append-only growth (split-view)   -> RFC 6962 consistency proof, verified offline
    9. tamper with a record and watch it fail  -> the whole point: forgery is detectable by anyone

Every check here is the SAME code path the standalone verifier and the production service run — this
file only orchestrates the public functions in ../canonical.py, ../merkle.py, ../log.py, ../pow.py.

    pip install cryptography
    python3 examples/offline_end_to_end.py      # from the repo root

No arguments, no files left behind (the log lives in a TemporaryDirectory), no network.
"""
from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path

# Import the registry core straight from the repo root (one dir up from examples/). We add the
# parent to sys.path rather than requiring an install so the example runs from a fresh clone with
# nothing but `cryptography` present — the same near-zero-trust posture the verifier itself keeps.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

import canonical  # noqa: E402
import merkle  # noqa: E402
import pow as powmod  # noqa: E402  (`pow` shadows the builtin only inside this module)
from log import RegistryLog  # noqa: E402


def _pubkey_hex(sk: Ed25519PrivateKey) -> str:
    return sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def build_signed_record(sk: Ed25519PrivateKey, rtype: str, subject: str | None, body: dict) -> dict:
    """Assemble one self-verifying record, byte-for-byte identical to what the issuer client and the
    live server produce. The id and the signature both commit to the SAME canonical bytes (the
    record minus its own `id`/`proof`), which is why the record is verifiable by anyone with only
    the public key — there is no server-side secret anywhere in this envelope."""
    pub_hex = _pubkey_hex(sk)
    did = canonical.did_key_from_pubkey_hex(pub_hex)
    body_for_hash = {
        "fas_registry": "v1",
        "type": rtype,
        "issuer": did,
        "subject": subject or did,           # identity records are self-subject
        "issued_at": canonical.canonical_occurred_at(canonical.parse_iso_utc("2026-01-01T00:00:00Z")),
        "body": body,
    }
    cb = canonical.canonical_bytes(body_for_hash)
    return {
        **body_for_hash,
        "id": hashlib.sha256(cb).hexdigest(),
        "proof": {
            "algo": "ed25519",
            "signed_over": canonical.SIGNED_OVER,
            "public_key": pub_hex,
            "signature": sk.sign(cb).hex(),
        },
    }


def _must_verify(record: dict, label: str) -> None:
    outcome = canonical.verify_record(record)
    if not outcome.valid:
        sys.exit(f"UNEXPECTED: {label} failed offline verification: {outcome.reasons}")
    print(f"   [OK] {label} verifies offline (id + ed25519 signature + issuer==did:key(pubkey))")


def main() -> None:
    print("Trust Registry — offline end-to-end walkthrough (no network)\n")

    # 1-2. Identity: the key IS the identity. The did:key is derived from the public key, so it is
    #      self-certifying — nobody assigns it, and the PoW stamp makes minting many of them costly.
    sk = Ed25519PrivateKey.generate()
    did = canonical.did_key_from_pubkey_hex(_pubkey_hex(sk))
    print(f"1. Generated ed25519 identity\n   {did}")
    nonce = powmod.mine(did)
    assert powmod.verify_pow(did, nonce), "freshly mined PoW must verify"
    print(f"2. Mined sybil-resistance PoW stamp (nonce={nonce}, {powmod.DEFAULT_POW_BITS} leading zero bits)\n")

    # 3. Identity record — carries the label, endpoints, and the PoW stamp in its body.
    identity = build_signed_record(sk, "identity", None, {
        "label": "Example Service",
        "endpoints": [{"type": "https", "url": "https://example.com"}],
        "pow": {"algo": "sha256-leading-zeros", "nonce": nonce, "bits": powmod.DEFAULT_POW_BITS},
    })
    print("3. Built + signed an identity record")

    # 4. Receipt — the money-adjacent type: proves an external settlement without the settler
    #    keeping per-settlement state. `amount` is integer base units as a string, never a float
    #    (a float is both lossy for money and rejected by the JCS numeric guard).
    receipt = build_signed_record(sk, "receipt", "settlement-demo-0001", {
        "settlement_id": "settlement-demo-0001",
        "outcome": "settled",
        "amount": "1000000",                 # 1 XRP in drops, as a decimal string
        "asset_id": "XRP",
        "ledger": "xrpl-mainnet",
        "tx_refs": ["0" * 64],               # a placeholder tx hash for the demo
    })
    print("4. Built + signed a settlement receipt\n")

    # 5. Offline verification — the registry is never in the trust path.
    print("5. Verifying both records offline:")
    _must_verify(identity, "identity")
    _must_verify(receipt, "receipt")
    print()

    with tempfile.TemporaryDirectory() as tmp:
        log = RegistryLog(
            log_path=Path(tmp) / "registry-log.jsonl",
            checkpoints_path=Path(tmp) / "checkpoints.jsonl",
        )
        log.load()

        # 6. Append to the tamper-evident, hash-chained log. Each entry commits to the previous
        #    entry's hash, so any edit to any past entry breaks every hash after it.
        r_ident = log.append(identity)
        r_receipt = log.append(receipt)
        print(f"6. Appended to local hash-chained log")
        print(f"   identity -> seq {r_ident['seq']}")
        print(f"   receipt  -> seq {r_receipt['seq']}, log head = {log.head[:16]}...\n")

        # 7. Inclusion proof: prove the receipt is in the tree of the current size, using only the
        #    proof hashes + the public root — recomputed and checked entirely offline.
        proof_size = log.seq_len
        ip = log.inclusion_proof_for_record(receipt["id"], proof_size)
        root_at_size = bytes.fromhex(log.tree_head(proof_size))
        ok_incl = merkle.verify_inclusion_proof(
            leaf=bytes.fromhex(ip["leaf_hash"]),
            leaf_index=ip["seq"],
            tree_size=ip["tree_size"],
            proof=[bytes.fromhex(h) for h in ip["proof"]],
            root=root_at_size,
        )
        if not ok_incl:
            sys.exit("UNEXPECTED: inclusion proof failed to verify")
        print(f"7. RFC 6962 inclusion proof for the receipt verifies against root "
              f"{root_at_size.hex()[:16]}... [OK]\n")

        # 8. Consistency proof: append more records, then prove the new (larger) tree is an
        #    append-only extension of the old one — never a fork or a silent rewrite. This is the
        #    check a split-view monitor runs on a schedule; the registry can't lie to a watcher
        #    that keeps its own past roots.
        old_size = log.seq_len
        old_root = bytes.fromhex(log.tree_head(old_size))
        for i in range(3):
            more = build_signed_record(sk, "attestation", None,
                                       {"statement": f"demo attestation {i}", "claims": {}, "refs": []})
            log.append(more)
        new_size = log.seq_len
        new_root = bytes.fromhex(log.tree_head(new_size))
        ok_cons = merkle.verify_consistency_proof(
            first=old_size,
            second=new_size,
            proof=[bytes.fromhex(h) for h in log.consistency_proof(old_size, new_size)],
            first_root=old_root,
            second_root=new_root,
        )
        if not ok_cons:
            sys.exit("UNEXPECTED: consistency proof failed to verify")
        print(f"8. RFC 6962 consistency proof (size {old_size} -> {new_size}) verifies: the log grew "
              f"append-only, no rewrite [OK]\n")

        # 9. Tamper demo: change one signed field. Two independent defenses catch it — the content
        #    hash (id) no longer matches, and the ed25519 signature no longer verifies. This is why
        #    a forged "validated" record cannot exist: verification depends on nobody's say-so.
        forged = {**receipt, "body": {**receipt["body"], "amount": "9999999999"}}
        recomputed = canonical.record_id(forged)
        tampered_outcome = canonical.verify_record(forged)
        print("9. Tamper test — bumped the receipt amount from 1000000 to 9999999999:")
        print(f"   stored id      {forged['id'][:32]}...")
        print(f"   recomputed id  {recomputed[:32]}...  (differs -> content changed)")
        if tampered_outcome.valid:
            sys.exit("SECURITY FAILURE: a tampered record verified as valid!")
        print(f"   verify_record REJECTS it: {tampered_outcome.reasons[0]}\n")

    print("All checks passed. Every step ran offline — the registry core is verifiable without "
          "trusting any server.")


if __name__ == "__main__":
    main()
