# Contributing

This repo is the verification core of the Frederick & Sons Trust Registry — the code whose correctness
the whole system depends on. Contributions that harden or clarify that core are welcome.

## Run the tests

```bash
pip install -r requirements.txt pytest
pytest tests/ -q          # 257 tests, all offline — no network required
```

The suite includes the full Wycheproof ed25519 adversarial vectors, exhaustive RFC 6962 Merkle proof
round-trips (tree sizes 1–40), and byte-for-byte parity between `canonical.py` and the standalone
`verify/verify_registry_record.py`. **All tests must stay green** — a red merkle or canonicalization
test is a security regression, not a flake.

## Ground rules

- **No new runtime dependencies.** stdlib + `cryptography` only. The whole point is that anyone can audit
  and run the verifier with a near-zero trust surface.
- **Fail closed.** Any ambiguity in parsing, verification, or proof-checking must reject, never accept.
- **Determinism.** Canonicalization is RFC 8785 JCS; if you touch it, the parity and vector tests must
  still pass byte-for-byte.
- Keep changes small and well-tested. Open an issue first for anything that changes the wire format or a
  signed field.

## License

MIT — see [`LICENSE`](LICENSE).
