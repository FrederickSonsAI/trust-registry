#!/usr/bin/env python3
"""Generate registry/testvectors/vectors.json: one signed record of each v1 type (identity,
attestation, rotation, revocation), used to lock registry/canonical.py and
fas-site/static/verify/verify_registry_record.py together byte-for-byte. The actual gate is
registry/tests/test_verifiers_agree.py, which loads this file (generating it first via
build_vectors() if missing) and asserts both implementations produce identical canonical bytes,
id, and verify outcome for every entry.

Idempotent at the file level (Fable convention): re-running with an existing vectors.json is a
no-op unless --force is passed, so this can be re-run without silently drifting a locked vector
set out from under anything that already depends on it.

Deterministic: every keypair is derived from a fixed 32-byte seed -- NOT real/production keys,
throwaway test fixtures only -- so the output is byte-identical across machines and runs, the same
property RFC 8032's own published Ed25519 test vectors rely on. issued_at is likewise a fixed
literal string, not "now", for the same reason.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # so `import canonical` works when run standalone
import canonical  # noqa: E402  (import after sys.path fix, must stay below it)
from pow import mine  # noqa: E402

OUT_PATH = Path(__file__).resolve().parent / "vectors.json"

# Fixed seeds -- throwaway test identities, never used for anything real. 32 raw bytes each.
_SEED_A = bytes(range(32))                              # 0x00..0x1f
_SEED_B = bytes((b ^ 0xFF) & 0xFF for b in range(32))    # 0xff..0xe0
_SEED_OLD = bytes((b * 3) % 256 for b in range(32))

_ISSUED_AT = "2026-07-10T04:22:31.000000Z"  # fixed literal, matches design doc's own example
_VECTOR_POW_BITS = 8  # small on purpose: vectors.json checks canonicalization/signature agreement,
                       # not abuse-gate difficulty -- 8 bits mines in well under a second


def _pubkey_hex(pk: Ed25519PrivateKey) -> str:
    return pk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()


def _sign(pk: Ed25519PrivateKey, envelope: dict) -> dict:
    """envelope has every top-level key EXCEPT id/proof; returns the full record."""
    body_bytes = canonical.canonical_bytes(envelope)
    signature = pk.sign(body_bytes)
    record = dict(envelope)
    record["id"] = hashlib.sha256(body_bytes).hexdigest()
    record["proof"] = {
        "algo": "ed25519",
        "signed_over": canonical.SIGNED_OVER,
        "public_key": _pubkey_hex(pk),
        "signature": signature.hex(),
    }
    return record


def build_vectors() -> dict:
    key_a = Ed25519PrivateKey.from_private_bytes(_SEED_A)
    key_b = Ed25519PrivateKey.from_private_bytes(_SEED_B)
    key_old = Ed25519PrivateKey.from_private_bytes(_SEED_OLD)

    did_a = canonical.did_key_from_pubkey_hex(_pubkey_hex(key_a))
    did_b = canonical.did_key_from_pubkey_hex(_pubkey_hex(key_b))
    did_old = canonical.did_key_from_pubkey_hex(_pubkey_hex(key_old))

    identity = _sign(key_a, {
        "fas_registry": "v1",
        "type": "identity",
        "issuer": did_a,
        "subject": did_a,
        "issued_at": _ISSUED_AT,
        "body": {
            "purpose": "issuer",
            "label": "Test Vector Issuer A",
            "endpoints": ["https://frederickandsons.xyz/fifty50"],
            "pow": {
                "algo": "sha256-leading-zeros",
                "bits": _VECTOR_POW_BITS,
                "nonce": mine(did_a, bits=_VECTOR_POW_BITS),
            },
        },
    })

    attestation = _sign(key_a, {
        "fas_registry": "v1",
        "type": "attestation",
        "issuer": did_a,
        "subject": did_b,
        "issued_at": _ISSUED_AT,
        "body": {
            "statement": "Test vector attestation: A vouches for B.",
            "claim": {"partnership_id": "pk_9", "model_version_id": "mv_3", "equity_share": "0.334000000000"},
            "refs": ["sha256:ab12cd34"],
        },
    })

    rotation = _sign(key_old, {
        "fas_registry": "v1",
        "type": "rotation",
        "issuer": did_old,
        "subject": did_old,
        "issued_at": _ISSUED_AT,
        "body": {"new_controller": did_b},
    })

    revocation = _sign(key_b, {
        "fas_registry": "v1",
        "type": "revocation",
        "issuer": did_b,
        "subject": did_b,
        "issued_at": _ISSUED_AT,
        "body": {"reason": "key compromise"},
    })

    return {
        "generated_by": "registry/testvectors/gen_vectors.py",
        "note": "Throwaway deterministic test keys, not real registry identities.",
        "vectors": [
            {"name": "identity", "record": identity},
            {"name": "attestation", "record": attestation},
            {"name": "rotation", "record": rotation},
            {"name": "revocation", "record": revocation},
        ],
    }


def write_vectors(data: dict, path: Path = OUT_PATH) -> None:
    """Shared with registry/tests/test_verifiers_agree.py's fallback generation path, so the two
    callers can't drift into writing the vectors file in two subtly different JSON formats."""
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="regenerate even if vectors.json already exists")
    args = parser.parse_args(argv)

    if OUT_PATH.exists() and not args.force:
        print(f"{OUT_PATH} already exists; skipping (use --force to regenerate)")
        return 0

    write_vectors(build_vectors())
    print(f"wrote {OUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
