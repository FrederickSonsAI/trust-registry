# Trust Registry — verification layer

[![tests](https://github.com/FrederickSonsAI/trust-registry/actions/workflows/tests.yml/badge.svg)](https://github.com/FrederickSonsAI/trust-registry/actions/workflows/tests.yml)

The provably-correct core of [Frederick & Sons' Trust Registry](https://frederickandsons.xyz/registry/):
canonicalization, the tamper-evident hash-chained log, RFC 6962 Merkle proofs, and the standalone
offline verifier — open, tested, and runnable without trusting anyone's server.

The live registry issues self-certifying `did:key` identities and ed25519-signed
attestation/rotation/revocation/receipt records to a public, non-custodial log. Every record is
independently verifiable offline: the verifier in `verify/` is stdlib + one crypto library, makes
zero network calls, and is proven to produce byte-identical output to the production service by
the test suite in this repo.

## What's here vs. what isn't

This repo is the **data-structure and cryptography layer** — the code whose correctness this whole
system depends on, and which a third party should be able to check without asking permission:

- `canonical.py` — RFC 8785 JCS canonicalization + record verification (`verify_record`)
- `merkle.py` — RFC 6962 Merkle tree: consistency proofs, inclusion proofs
- `log.py` — the append-only, hash-chained log + checkpoint signing
- `pow.py` — the proof-of-work sybil-resistance stamp used at identity registration
- `verify/` — the standalone offline verifier, the issuer client, and the gossip/split-view monitor
  (identical to what's served live at `frederickandsons.xyz/verify/`)
- `tests/` + `testvectors/` — 257 tests, including the full Wycheproof (150 cases) and
  ed25519-speccheck adversarial suites, exhaustive Merkle proof round-trips across tree sizes
  1–40, and byte-for-byte parity checks between this repo's `canonical.py` and the standalone
  verifier's independent re-implementation

**Not here, deliberately:** the network-facing API (rate limits, abuse-gate thresholds,
proof-of-work difficulty tuning), and anything that touches the operator's XRPL wallet (root
signing, on-ledger anchoring). Publishing exact abuse-gate calibration mostly helps an attacker
find the edge of it; the wallet-adjacent code stays closed because this is a solo-operated
service with no team to fast-patch a subtle bug if one turned up. Those pieces are exercised
end-to-end against the **live** service — see below.

## Run it yourself

```
pip install -r requirements.txt
pip install pytest
pytest tests/ -q
```

No network access required — every test in this repo runs against local fixtures and the bundled
test vectors.

## Verify a real record from the live service

```
curl -s "https://frederickandsons.xyz/registry/v1/records" | python3 -m json.tool  # browse
curl -s "https://frederickandsons.xyz/registry/v1/records/<id>" -o record.json      # pick one
python3 verify/verify_registry_record.py record.json                                # VALID / INVALID
```

`verify/verify_registry_record.py` never phones home — it recomputes the canonical bytes, the
record id, the `did:key` derivation, and the ed25519 signature entirely locally.

## On-ledger anchoring

Every checkpoint of the log is also published as a real XRPL mainnet transaction (an `AccountSet`
carrying the root hash as a memo), independently checkable via any XRPL explorer or `account_tx` —
see the latest one at `GET https://frederickandsons.xyz/registry/v1/log/root` (`xrpl_anchor` field)
or on the [registry page](https://frederickandsons.xyz/registry/). That integration is part of the
closed service (it touches the operator wallet), but the root it anchors is exactly the `tree_head`
this repo's `log.py`/`merkle.py` compute — reproducible, not just claimed.

## License

MIT. See `LICENSE`.
