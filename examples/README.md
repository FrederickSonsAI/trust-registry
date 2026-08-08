# Examples

Everything here uses only the standalone tools in [`../verify/`](../verify) — Python stdlib plus
`cryptography`, and **zero trust in any server**. Every read-only example runs against the live
Frederick & Sons registry as-is; the write example needs your own instance.

```bash
pip install cryptography
```

## 0. Full offline walkthrough — no server, no network

The fastest way to see what the whole chain actually does. [`offline_end_to_end.py`](offline_end_to_end.py)
runs the entire trust flow against a throwaway local log: generate an identity, mine the PoW stamp,
sign an identity record and a settlement receipt, verify both offline, append them to a hash-chained
log, prove one record's Merkle inclusion, prove the log grew append-only (the split-view check), and
finally tamper with a record and watch verification reject it — every step through the same functions
the live service uses.

```bash
python3 examples/offline_end_to_end.py      # from the repo root; needs only `cryptography`
```

No arguments, no network, nothing left behind. Start here, then use the recipes below against the
live registry.

## 1. Verify a live record, offline

Fetch a real signed record from the live registry and check its id, signature, and issuer binding
entirely on your own machine — the registry is never in the trust path:

```bash
# browse the log and copy a record id
curl -s "https://frederickandsons.xyz/registry/v1/records?limit=5" | python3 -m json.tool

# fetch one bare signed record and verify it locally
curl -s "https://frederickandsons.xyz/registry/v1/records/<ID>" -o record.json
python3 ../verify/verify_registry_record.py record.json      # -> VALID / INVALID
```

## 2. Check the on-ledger anchor yourself

Every checkpoint's Merkle root is anchored on XRPL mainnet. Confirm the served root matches the
on-chain memo — no need to trust our word:

```bash
curl -s "https://frederickandsons.xyz/registry/v1/log/root" | python3 -m json.tool
# take xrpl_anchor.tx_hash, look it up on any XRPL explorer or node:
# its Memo carries {"seq": ..., "tree_head": ...} — compare it to the root above.
```

## 3. Be your own split-view monitor

Detect a forked or rolled-back log from any machine, on a schedule — the registry can't lie to a
watcher that keeps its own consistency proofs:

```bash
python3 ../verify/registry_gossip_client.py https://frederickandsons.xyz/registry
```

## 4. Publish your own records

`../verify/fas_registry_client.py` is a full issuer client — keygen, identity, attest, rotate, revoke.
It writes **real** records, so point it at **your own** registry instance for testing, not a production
one:

```bash
python3 ../verify/fas_registry_client.py keygen
python3 ../verify/fas_registry_client.py identity --label "My Service" --endpoint https://example.com
python3 ../verify/fas_registry_client.py attest --statement "example.com is our production domain"
```

Your private key never leaves your machine — records are signed locally and only the signed JSON is
sent. Add `--dry-run` to any publish command to validate against a registry without writing.
